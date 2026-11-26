//! Flows as the objects of log events.

use chrono::DateTime;
use ordered_float::NotNan;
use rustflow_core::{common_flow::CommonFlow, for_each_flow_field, value::Value as FlowValue};
use vrl::value::{KeyString, ObjectMap, Value};

/// Defines `COMMON_FIELD_KEYS` and `common_flow_object` from the fields of a `CommonFlow`, each a kind and whether it is
/// always set, as `for_each_flow_field!` lists them.
macro_rules! common_flow_object {
    ($($name:ident: $kind:ident $presence:ident,)*) => {
        /// The keys of a flow's common fields, which extra fields must not take.
        pub(super) const COMMON_FIELD_KEYS: &[&str] = &[
            $( common_flow_object!(@key $kind, $name), )*
        ];

        /// A flow as an object of the fields of a `CommonFlow`, unset fields left out.
        pub(super) fn common_flow_object(flow: &CommonFlow) -> ObjectMap {
            let mut object = ObjectMap::new();
            $( common_flow_object!(@field object, flow.$name, $name, $kind, $presence); )*
            object
        }
    };
    (@field $object:ident, $value:expr, $name:ident, $kind:ident, required) => {
        $object.insert(
            field_key(stringify!($kind), stringify!($name)),
            common_flow_object!(@value $kind, $value),
        );
    };
    (@field $object:ident, $value:expr, $name:ident, $kind:ident, optional) => {
        if let Some(value) = $value {
            $object.insert(
                field_key(stringify!($kind), stringify!($name)),
                common_flow_object!(@value $kind, value),
            );
        }
    };
    (@key Timestamp, $name:ident) => {
        strip_ns(stringify!($name))
    };
    (@key $kind:ident, $name:ident) => { stringify!($name) };
    (@value Protocol, $value:expr) => { Value::from($value.name()) };
    (@value Timestamp, $value:expr) => { Value::Timestamp(DateTime::from_timestamp_nanos($value)) };
    (@value U8, $value:expr) => { Value::Integer(i64::from($value)) };
    (@value U16, $value:expr) => { Value::Integer(i64::from($value)) };
    (@value U32, $value:expr) => { Value::Integer(i64::from($value)) };
    (@value U64, $value:expr) => { unsigned($value) };
    (@value Ip, $value:expr) => { Value::from($value.to_string()) };
    (@value Mac, $value:expr) => { Value::from($value.to_string()) };
}

for_each_flow_field!(common_flow_object);

/// A `CommonFlow` field's key. Times in nanoseconds become timestamps, and lose the `_ns` of
/// their names.
fn field_key(kind: &str, name: &'static str) -> KeyString {
    match kind {
        "Timestamp" => KeyString::from(strip_ns(name)),
        _ => KeyString::from(name),
    }
}

/// `name` without a trailing `_ns`.
const fn strip_ns(name: &'static str) -> &'static str {
    match name.as_bytes() {
        [.., b'_', b'n', b's'] => name.split_at(name.len() - 3).0,
        _ => name,
    }
}

/// An information element's value as Vector holds it: integers and floats as numbers, date-times
/// as timestamps, and addresses and octets in their RFC 7373 textual form. Lists, which have no
/// such form, and values to ignore are `None`.
pub(super) fn value_of(value: &FlowValue) -> Option<Value> {
    Some(match value {
        FlowValue::Unsigned8(v) => Value::Integer(i64::from(*v)),
        FlowValue::Unsigned16(v) => Value::Integer(i64::from(*v)),
        FlowValue::Unsigned32(v) => Value::Integer(i64::from(*v)),
        FlowValue::Unsigned64(v) => unsigned(*v),
        FlowValue::Signed8(v) => Value::Integer(i64::from(*v)),
        FlowValue::Signed16(v) => Value::Integer(i64::from(*v)),
        FlowValue::Signed32(v) => Value::Integer(i64::from(*v)),
        FlowValue::Signed64(v) => Value::Integer(*v),
        FlowValue::Float32(v) => Value::Float(NotNan::new(f64::from(*v)).ok()?),
        FlowValue::Float64(v) => Value::Float(NotNan::new(*v).ok()?),
        FlowValue::Boolean(v) => Value::Boolean(*v),
        // A fixed-length string is padded with trailing NULs, which are not part of the value.
        FlowValue::String(v) => Value::from(v.trim_end_matches('\0')),
        FlowValue::MacAddress(v) => Value::from(v.to_string()),
        FlowValue::Ipv4Address(v) => Value::from(v.to_string()),
        FlowValue::Ipv6Address(v) => Value::from(v.to_string()),
        FlowValue::DateTimeSeconds(_)
        | FlowValue::DateTimeMilliseconds(_)
        | FlowValue::DateTimeMicroseconds(_)
        | FlowValue::DateTimeNanoseconds(_) => match value
            .to_timestamp()
            .and_then(|time| i64::try_from(time.as_nanosecond()).ok())
        {
            Some(nanos) => Value::Timestamp(DateTime::from_timestamp_nanos(nanos)),
            None => Value::from(value.to_text().ok()?),
        },
        FlowValue::BasicList(_)
        | FlowValue::SubTemplateList(_)
        | FlowValue::SubTemplateMultiList(_)
        | FlowValue::Null => return None,
        // Octet arrays, unsigned256, and whatever later versions add.
        _ => Value::from(value.to_text().ok()?),
    })
}

/// An unsigned 64-bit integer, as a string when it is past the integers Vector holds.
fn unsigned(value: u64) -> Value {
    i64::try_from(value).map_or_else(|_| Value::from(value.to_string()), Value::Integer)
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};

    use chrono::{TimeZone, Utc};
    use rustflow_core::value::MacAddress;
    use similar_asserts::assert_eq;
    use vrl::value;

    use rustflow_core::common_flow::FlowType;

    use super::*;

    #[test]
    fn common_field_keys_name_timestamps_without_ns() {
        assert!(COMMON_FIELD_KEYS.contains(&"time_received"));
        assert!(COMMON_FIELD_KEYS.contains(&"src_addr"));
        assert!(!COMMON_FIELD_KEYS.contains(&"time_received_ns"));
        assert_eq!(COMMON_FIELD_KEYS.len(), CommonFlow::FIELD_NAMES.len());
    }

    #[test]
    fn values_are_typed() {
        use std::net::Ipv6Addr;

        let cases = [
            (FlowValue::Unsigned16(443), Some(value!(443))),
            (
                FlowValue::Unsigned64(u64::MAX),
                Some(value!("18446744073709551615")),
            ),
            (FlowValue::Signed32(-3), Some(value!(-3))),
            (FlowValue::Float64(f64::NAN), None),
            (FlowValue::Boolean(true), Some(value!(true))),
            (FlowValue::String("eth0\0\0".into()), Some(value!("eth0"))),
            (
                FlowValue::Ipv6Address(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 3)),
                Some(value!("2001:db8::3")),
            ),
            (
                FlowValue::MacAddress(MacAddress::from([0, 0x1b, 0x21, 0xaa, 0xbb, 0xcc])),
                Some(value!("00:1b:21:aa:bb:cc")),
            ),
            (
                FlowValue::OctetArray(vec![0, 0x64, 1]),
                Some(value!("006401")),
            ),
            (
                FlowValue::DateTimeMilliseconds(1_352_140_261_135),
                Some(Value::Timestamp(
                    Utc.timestamp_millis_opt(1_352_140_261_135).unwrap(),
                )),
            ),
            (FlowValue::Null, None),
        ];
        for (flow_value, expected) in cases {
            assert_eq!(value_of(&flow_value), expected, "{flow_value:?}");
        }
    }

    #[test]
    fn common_flows_have_typed_fields() {
        let mut flow = CommonFlow::new(
            FlowType::Ipfix,
            1_700_000_000_000_000_000,
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)),
            7,
        );
        flow.src_addr = Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)));
        flow.bytes = Some(1_000);
        flow.packets = Some(u64::MAX);
        flow.src_port = Some(443);
        flow.src_mac = Some(MacAddress::from([0, 0x1b, 0x21, 0xaa, 0xbb, 0xcc]));

        assert_eq!(
            Value::Object(common_flow_object(&flow)),
            value!({
                "flow_type": "ipfix",
                "time_received": (Utc.timestamp_opt(1_700_000_000, 0).unwrap()),
                "sampler_address": "192.0.2.10",
                "sequence_num": 7,
                "bytes": 1_000,
                "packets": "18446744073709551615",
                "src_addr": "192.0.2.1",
                "src_mac": "00:1b:21:aa:bb:cc",
                "src_port": 443,
            })
        );
    }
}
