//! The `netflow` source: flow records from NetFlow v5, NetFlow v9, IPFIX, and sFlow v5 exporters,
//! received over UDP and decoded with `rustflow`.

use std::{
    borrow::Cow,
    collections::HashSet,
    io,
    net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4},
    time::{Duration, SystemTime},
};

use chrono::{DateTime, Utc};
use listenfd::ListenFd;
use rustflow_core::{
    common_flow::{CommonFlow, ExtraFields},
    information_element::{DataType, ElementId, InformationElement, Registry},
    reader::{AsyncReader, Batch, NetflowProcessor, Read, ReadError, SflowProcessor},
};
use serde_with::serde_as;
use tokio::net::UdpSocket;
use vector_lib::{
    EstimatedJsonEncodedSizeOf,
    config::{LegacyKey, LogNamespace},
    configurable::configurable_component,
    internal_event::{
        ByteSize, BytesReceived, CountByteSize, EventsReceived, InternalEventHandle as _,
        Protocol as TransportProtocol, emit, register,
    },
    lookup::{OwnedValuePath, lookup_v2::OptionalValuePath, owned_value_path, path},
    schema::Definition,
};
use vrl::value::{KeyString, Kind, kind::Collection};

use self::event::{COMMON_FIELD_KEYS, common_flow_object, value_of};
use super::util::net::{SocketListenAddr, try_bind_udp_socket};
use crate::{
    SourceSender,
    config::{
        DataType as EventDataType, GenerateConfig, Resource, SourceConfig, SourceContext,
        SourceOutput, log_schema,
    },
    event::LogEvent,
    internal_events::{
        NetflowMetrics, NetflowParseError, NetflowUnknownVersionError, SocketBindError, SocketMode,
        SocketReceiveError, StreamClosedError,
    },
    net,
    shutdown::ShutdownSignal,
    sources::SourceError,
};

mod event;

/// Configuration for the `netflow` source.
#[serde_as]
#[configurable_component(source(
    "netflow",
    "Collect flow records from NetFlow, IPFIX, and sFlow exporters."
))]
#[derive(Clone, Debug)]
#[serde(deny_unknown_fields)]
pub struct NetflowConfig {
    address: SocketListenAddr,

    #[serde(default)]
    family: FlowFamily,

    /// The time, in seconds, a NetFlow v9 or IPFIX template is kept after it was last received.
    ///
    /// Data that arrives after its template has expired, or before it was ever received, such as
    /// right after Vector starts, cannot be decoded and is dropped until the exporter sends the
    /// template again. Exporters resend their templates periodically; this should be longer than
    /// that interval. An exporter not heard from for this long is forgotten.
    #[serde(default = "default_template_timeout")]
    #[serde_as(as = "serde_with::DurationSeconds<u64>")]
    #[configurable(metadata(docs::human_name = "Template Timeout"))]
    template_timeout_secs: Duration,

    /// Information elements to add to each flow, besides its common fields, keyed by their names.
    ///
    /// Only NetFlow v9 and IPFIX data records have elements to take them from; a record that
    /// lacks one leaves its field out.
    #[serde(default)]
    #[configurable(metadata(docs::examples = "example_extra_fields()"))]
    extra_fields: Vec<ExtraField>,

    /// The size of the receive buffer used for the listening socket.
    #[configurable(metadata(docs::type_unit = "bytes"))]
    receive_buffer_bytes: Option<usize>,

    /// Overrides the name of the log field used to add the exporter's IP address to each event.
    ///
    /// By default, the [global `log_schema.host_key` option][global_host_key] is used.
    ///
    /// Set to `""` to suppress this key.
    ///
    /// [global_host_key]: https://vector.dev/docs/reference/configuration/global-options/#log_schema.host_key
    host_key: Option<OptionalValuePath>,

    /// The namespace to use for logs. This overrides the global setting.
    #[configurable(metadata(docs::hidden))]
    #[serde(default)]
    log_namespace: Option<bool>,
}

/// The flow protocols to listen for.
///
/// NetFlow and IPFIX share the version field at the start of a datagram, so one port serves all
/// three; sFlow has a port of its own.
#[configurable_component]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum FlowFamily {
    /// NetFlow v5, NetFlow v9, and IPFIX, told apart by the version of each datagram.
    #[default]
    Netflow,

    /// sFlow v5.
    Sflow,
}

impl FlowFamily {
    const fn name(self) -> &'static str {
        match self {
            Self::Netflow => "netflow",
            Self::Sflow => "sflow",
        }
    }
}

/// An information element to add to each flow.
#[configurable_component]
#[derive(Clone, Debug)]
#[serde(deny_unknown_fields)]
pub struct ExtraField {
    /// The element's name, which its values are keyed by.
    ///
    /// Without `id`, this is the name of an element in [IANA's registry][iana], such as
    /// `ingressPhysicalInterface`. With `id`, it is any name, given to that element.
    ///
    /// [iana]: https://www.iana.org/assignments/ipfix/ipfix.xhtml
    #[configurable(metadata(docs::examples = "ingressPhysicalInterface"))]
    #[configurable(metadata(docs::examples = "ntopL7Protocol"))]
    name: String,

    /// The element's ID, for an element not named in IANA's registry, such as a vendor's.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[configurable(metadata(docs::examples = 80))]
    id: Option<u16>,

    /// The private enterprise number of the vendor that defines the element. Only with `id`.
    ///
    /// Without it, or with `0`, the element is IANA's.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[configurable(metadata(docs::examples = 35632))]
    enterprise_number: Option<u32>,

    /// The data type the element's values are decoded as. Only with `id`.
    ///
    /// Without it, an element in IANA's registry is decoded by its registered type, and any other
    /// as an octet array, written as hexadecimal.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    data_type: Option<ElementDataType>,
}

/// The data type of an information element's values, as IANA's IPFIX data types registry names
/// them.
#[configurable_component]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ElementDataType {
    /// Bytes, written as hexadecimal.
    OctetArray,
    /// An unsigned 8-bit integer.
    Unsigned8,
    /// An unsigned 16-bit integer.
    Unsigned16,
    /// An unsigned 32-bit integer.
    Unsigned32,
    /// An unsigned 64-bit integer.
    Unsigned64,
    /// A signed 8-bit integer.
    Signed8,
    /// A signed 16-bit integer.
    Signed16,
    /// A signed 32-bit integer.
    Signed32,
    /// A signed 64-bit integer.
    Signed64,
    /// A single-precision floating-point number.
    Float32,
    /// A double-precision floating-point number.
    Float64,
    /// A boolean.
    Boolean,
    /// A MAC address.
    MacAddress,
    /// A UTF-8 string.
    String,
    /// A time, in seconds since the UNIX epoch.
    DateTimeSeconds,
    /// A time, in milliseconds since the UNIX epoch.
    DateTimeMilliseconds,
    /// A time, as an NTP timestamp of microsecond precision.
    DateTimeMicroseconds,
    /// A time, as an NTP timestamp of nanosecond precision.
    DateTimeNanoseconds,
    /// An IPv4 address.
    Ipv4Address,
    /// An IPv6 address.
    Ipv6Address,
}

impl From<ElementDataType> for DataType {
    fn from(data_type: ElementDataType) -> Self {
        match data_type {
            ElementDataType::OctetArray => Self::OctetArray,
            ElementDataType::Unsigned8 => Self::Unsigned8,
            ElementDataType::Unsigned16 => Self::Unsigned16,
            ElementDataType::Unsigned32 => Self::Unsigned32,
            ElementDataType::Unsigned64 => Self::Unsigned64,
            ElementDataType::Signed8 => Self::Signed8,
            ElementDataType::Signed16 => Self::Signed16,
            ElementDataType::Signed32 => Self::Signed32,
            ElementDataType::Signed64 => Self::Signed64,
            ElementDataType::Float32 => Self::Float32,
            ElementDataType::Float64 => Self::Float64,
            ElementDataType::Boolean => Self::Boolean,
            ElementDataType::MacAddress => Self::MacAddress,
            ElementDataType::String => Self::String,
            ElementDataType::DateTimeSeconds => Self::DateTimeSeconds,
            ElementDataType::DateTimeMilliseconds => Self::DateTimeMilliseconds,
            ElementDataType::DateTimeMicroseconds => Self::DateTimeMicroseconds,
            ElementDataType::DateTimeNanoseconds => Self::DateTimeNanoseconds,
            ElementDataType::Ipv4Address => Self::Ipv4Address,
            ElementDataType::Ipv6Address => Self::Ipv6Address,
        }
    }
}

const fn default_template_timeout() -> Duration {
    Duration::from_mins(30)
}

fn example_extra_fields() -> Vec<ExtraField> {
    vec![
        ExtraField {
            name: "ingressPhysicalInterface".to_owned(),
            id: None,
            enterprise_number: None,
            data_type: None,
        },
        ExtraField {
            name: "ntopL7Protocol".to_owned(),
            id: Some(80),
            enterprise_number: Some(35_632),
            data_type: Some(ElementDataType::Unsigned16),
        },
    ]
}

/// The extra fields of a configuration, resolved: the registry to decode them by, the elements
/// for the processor to take from each record, and the key of each, in the same order.
struct ResolvedExtraFields {
    registry: Registry,
    fields: ExtraFields,
    keys: Vec<KeyString>,
}

impl ResolvedExtraFields {
    fn new(extra_fields: &[ExtraField]) -> crate::Result<Self> {
        let mut registry = Registry::iana();
        let mut ids = Vec::with_capacity(extra_fields.len());
        let mut keys = Vec::with_capacity(extra_fields.len());
        let mut names = HashSet::new();
        for field in extra_fields {
            let name = field.name.as_str();
            if COMMON_FIELD_KEYS.contains(&name) {
                return Err(
                    format!("Extra field `{name}` has the name of a common flow field.").into(),
                );
            }
            if !names.insert(name) {
                return Err(format!("Extra field `{name}` is listed more than once.").into());
            }
            let id = match field.id {
                None => {
                    if field.enterprise_number.is_some() || field.data_type.is_some() {
                        return Err(format!(
                            "Extra field `{name}` sets `enterprise_number` or `data_type` without `id`."
                        )
                        .into());
                    }
                    registry.find(name).ok_or_else(|| {
                        format!(
                            "Extra field `{name}` is not an element of IANA's registry; set `id` for an element by number."
                        )
                    })?
                }
                Some(id) => {
                    let enterprise_number = field.enterprise_number.filter(|&number| number != 0);
                    let element = ElementId::new(enterprise_number, id)
                        .map_err(|error| format!("Extra field `{name}`: {error}."))?;
                    let data_type = match (field.data_type, registry.get(element)) {
                        (Some(data_type), _) => Some(data_type.into()),
                        (None, Some(_)) => None,
                        (None, None) => Some(DataType::OctetArray),
                    };
                    if let Some(data_type) = data_type {
                        registry
                            .insert(InformationElement {
                                id: element,
                                name: Cow::Owned(field.name.clone()),
                                data_type,
                                semantic: None,
                                unit: None,
                                range: None,
                                description: None,
                            })
                            .map_err(|error| format!("Extra field `{name}`: {error}."))?;
                    }
                    element
                }
            };
            if let Some(index) = ids.iter().position(|&known| known == id) {
                return Err(format!(
                    "Extra fields `{}` and `{name}` are the same element.",
                    keys[index]
                )
                .into());
            }
            ids.push(id);
            keys.push(KeyString::from(name));
        }
        Ok(Self {
            registry,
            fields: ExtraFields::new(ids),
            keys,
        })
    }
}
impl NetflowConfig {
    /// A configuration listening on `address` with every other option at its default.
    #[must_use]
    pub const fn from_address(address: SocketListenAddr) -> Self {
        Self {
            address,
            family: FlowFamily::Netflow,
            template_timeout_secs: default_template_timeout(),
            extra_fields: Vec::new(),
            receive_buffer_bytes: None,
            host_key: None,
            log_namespace: None,
        }
    }

    fn host_key(&self) -> Option<OwnedValuePath> {
        self.host_key
            .clone()
            .map_or_else(|| log_schema().host_key().cloned(), |key| key.path)
    }

    /// The `rustflow` processor of the family listened for, which takes `extra` from each flow's
    /// record.
    fn processor(&self, extra: ResolvedExtraFields) -> FlowProcessor {
        match self.family {
            FlowFamily::Netflow => FlowProcessor::Netflow(
                NetflowProcessor::new(extra.registry)
                    .with_template_ttl(self.template_timeout_secs)
                    .with_extra_fields(extra.fields),
            ),
            FlowFamily::Sflow => {
                if !self.extra_fields.is_empty() {
                    warn!(
                        message = "Extra fields are ignored: sFlow records have no information elements to take them from."
                    );
                }
                FlowProcessor::Sflow(SflowProcessor)
            }
        }
    }

    fn schema_definition(&self, log_namespace: LogNamespace) -> Definition {
        let host_key = self.host_key().map(LegacyKey::InsertIfEmpty);
        Definition::new_with_default_metadata(
            Kind::object(Collection::from_unknown(Kind::any())),
            [log_namespace],
        )
        .with_standard_vector_source_metadata()
        .with_source_metadata(
            Self::NAME,
            host_key,
            &owned_value_path!("host"),
            Kind::bytes(),
            Some("host"),
        )
        .with_source_metadata(
            Self::NAME,
            Some(LegacyKey::InsertIfEmpty(owned_value_path!("flow_type"))),
            &owned_value_path!("flow_type"),
            Kind::bytes(),
            None,
        )
    }
}

impl GenerateConfig for NetflowConfig {
    fn generate_config() -> serde_json::Value {
        serde_json::to_value(Self::from_address(SocketListenAddr::SocketAddr(
            SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 2055)),
        )))
        .unwrap()
    }
}

#[async_trait::async_trait]
#[typetag::serde(name = "netflow")]
impl SourceConfig for NetflowConfig {
    async fn build(&self, cx: SourceContext) -> crate::Result<super::Source> {
        let log_namespace = cx.log_namespace(self.log_namespace);
        let extra = ResolvedExtraFields::new(&self.extra_fields)?;
        let events = EventBuilder {
            host_key: self.host_key(),
            extra_keys: extra.keys.clone(),
            log_namespace,
        };
        let source = NetflowSource {
            config: self.clone(),
            processor: self.processor(extra),
            events,
        };
        Ok(Box::pin(source.run(cx.shutdown, cx.out)))
    }

    fn outputs(&self, global_log_namespace: LogNamespace) -> Vec<SourceOutput> {
        let log_namespace = global_log_namespace.merge(self.log_namespace);
        vec![SourceOutput::new_maybe_logs(
            EventDataType::Log,
            self.schema_definition(log_namespace),
        )]
    }

    fn resources(&self) -> Vec<Resource> {
        vec![self.address.as_udp_resource()]
    }

    fn can_acknowledge(&self) -> bool {
        false
    }
}

struct NetflowSource {
    config: NetflowConfig,
    processor: FlowProcessor,
    events: EventBuilder,
}

/// The `rustflow` processor of the family listened for.
enum FlowProcessor {
    Netflow(NetflowProcessor),
    Sflow(SflowProcessor),
}

impl FlowProcessor {
    fn reader(self, socket: UdpSocket) -> FlowReader {
        match self {
            Self::Netflow(processor) => FlowReader::Netflow(AsyncReader::new(socket, processor)),
            Self::Sflow(processor) => FlowReader::Sflow(AsyncReader::new(socket, processor)),
        }
    }
}

/// A `rustflow` reader of the family listened for. Its processor keeps the templates and options
/// of each exporter between datagrams, and applies what the options say, such as sampling rates,
/// to the flows.
enum FlowReader {
    Netflow(AsyncReader<NetflowProcessor>),
    Sflow(AsyncReader<SflowProcessor>),
}

impl FlowReader {
    /// Receives a datagram and decodes its flows. Cancel-safe: a datagram is decoded in the poll
    /// that receives it.
    async fn read_datagram(&mut self) -> io::Result<Read<Batch>> {
        match self {
            Self::Netflow(reader) => reader.read_datagram().await,
            Self::Sflow(reader) => reader.read_datagram().await,
        }
    }
}

/// What an event is made of besides its fields.
struct EventBuilder {
    host_key: Option<OwnedValuePath>,
    /// The key of each extra field, in the order of a flow's extra values.
    extra_keys: Vec<KeyString>,
    log_namespace: LogNamespace,
}

impl EventBuilder {
    /// The event of `flow`, received from `exporter` at `received`.
    fn build(&self, flow: &CommonFlow, exporter: IpAddr, received: DateTime<Utc>) -> LogEvent {
        let mut object = common_flow_object(flow);
        for (key, value) in self.extra_keys.iter().zip(flow.extra.as_slice()) {
            if let Some(value) = value.as_ref().and_then(value_of) {
                object.insert(key.clone(), value);
            }
        }
        let mut log = LogEvent::from(object);
        self.log_namespace.insert_standard_vector_source_metadata(
            &mut log,
            NetflowConfig::NAME,
            received,
        );
        self.log_namespace.insert_source_metadata(
            NetflowConfig::NAME,
            &mut log,
            self.host_key.as_ref().map(LegacyKey::InsertIfEmpty),
            path!("host"),
            exporter.to_string(),
        );
        self.log_namespace.insert_source_metadata(
            NetflowConfig::NAME,
            &mut log,
            Some(LegacyKey::InsertIfEmpty(path!("flow_type"))),
            path!("flow_type"),
            flow.flow_type.name(),
        );
        log
    }
}

impl NetflowSource {
    async fn run(
        self,
        mut shutdown: ShutdownSignal,
        mut out: SourceSender,
    ) -> Result<(), SourceError> {
        let config = &self.config;
        let socket = try_bind_udp_socket(config.address, ListenFd::from_env())
            .await
            .map_err(|error| {
                emit(SocketBindError {
                    mode: SocketMode::Udp,
                    error: &error,
                });
                SourceError::from(error)
            })?;
        if let Some(receive_buffer_bytes) = config.receive_buffer_bytes
            && let Err(error) = net::set_receive_buffer_size(&socket, receive_buffer_bytes)
        {
            warn!(message = "Failed configuring receive buffer size on UDP socket.", %error);
        }
        info!(message = "Listening.", address = %config.address);
        let mut reader = self.processor.reader(socket);

        let bytes_received = register(BytesReceived::from(TransportProtocol::UDP));
        let events_received = register(EventsReceived);
        let mut metrics = NetflowMetrics::new(config.family.name());

        loop {
            let read = tokio::select! {
                read = reader.read_datagram() => match read {
                    Ok(read) => read,
                    Err(error) => {
                        emit(SocketReceiveError {
                            mode: SocketMode::Udp,
                            error: &error,
                        });
                        return Err(SourceError::from(error));
                    }
                },
                _ = &mut shutdown => return Ok(()),
            };
            let batch = match read {
                Read::Item(batch) => batch,
                Read::Malformed {
                    from,
                    length,
                    error,
                } => {
                    bytes_received.emit(ByteSize(length));
                    metrics.datagram_received(from.ip(), length, SystemTime::now());
                    report(config.family, &error, from, &mut metrics);
                    continue;
                }
                Read::Timeout => continue,
            };

            let exporter = batch.from.ip();
            let time = SystemTime::from(batch.received);
            bytes_received.emit(ByteSize(batch.length));
            metrics.datagram_received(exporter, batch.length, time);
            metrics.datagram_processed(
                exporter,
                batch.summary.flow_type.name(),
                batch.summary.flows,
                batch.summary.undecoded_sets,
            );
            if batch.flows.is_empty() {
                continue;
            }

            let received = DateTime::<Utc>::from(time);
            let events: Vec<_> = batch
                .flows
                .iter()
                .map(|flow| self.events.build(flow, exporter, received))
                .collect();
            let count = events.len();
            events_received.emit(CountByteSize(
                count,
                events.estimated_json_encoded_size_of(),
            ));

            tokio::select! {
                result = out.send_batch(events) => {
                    if result.is_err() {
                        emit(StreamClosedError { count });
                        return Ok(());
                    }
                }
                _ = &mut shutdown => return Ok(()),
            }
        }
    }
}

/// Counts and logs a datagram of `family` that could not be decoded.
fn report(
    family: FlowFamily,
    error: &ReadError,
    exporter: SocketAddr,
    metrics: &mut NetflowMetrics,
) {
    if let ReadError::Parse { flow_type, .. } = error {
        let protocol = flow_type.name();
        metrics.parse_error(exporter.ip(), protocol);
        emit(NetflowParseError {
            exporter,
            protocol,
            error_code: "invalid_packet",
            error,
        });
    } else {
        // A datagram too short to hold a version, or of a version the family does not have.
        metrics.unknown_version(exporter.ip());
        emit(NetflowUnknownVersionError {
            exporter,
            family: family.name(),
            error,
        });
    }
}

#[cfg(test)]
mod tests;
