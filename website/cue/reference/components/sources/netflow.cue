package metadata

components: sources: netflow: {
	_port: 2055

	title: "NetFlow"

	classes: {
		delivery: "best_effort"
		deployment_roles: ["aggregator"]
		development:   "beta"
		egress_method: "stream"
		stateful:      false
	}

	features: {
		auto_generated:   true
		acknowledgements: false
		multiline: enabled: false
		receive: {
			from: {
				service: services.netflow
				interface: socket: {
					api: {
						title: "IPFIX"
						url:   urls.rfc_7011
					}
					direction: "incoming"
					port:      _port
					protocols: ["udp"]
					ssl: "disabled"
				}
			}
			receive_buffer_bytes: enabled: true
			keepalive: enabled:            false
			tls: enabled:                  false
		}
	}

	support: {
		requirements: []
		warnings: []
	}

	installation: {
		platform_name: null
	}

	configuration: generated.components.sources.netflow.configuration

	output: logs: flow: {
		description: """
			A flow record, with the same fields whatever protocol it arrived in. A field the
			exporter did not send is left out.
			"""
		fields: {
			bgp_next_hop: {
				description: "The BGP next hop address."
				required:    false
				type: string: {
					examples: ["198.51.100.254"]
				}
			}
			bytes: {
				description: "The number of bytes in the flow, before any sampling is accounted for."
				required:    false
				type: uint: {
					examples: [1500]
					unit: "bytes"
				}
			}
			dst_addr: {
				description: "The destination IP address."
				required:    false
				type: string: {
					examples: ["198.51.100.2"]
				}
			}
			dst_as: {
				description: "The destination BGP autonomous system number."
				required:    false
				type: uint: {
					examples: [64501]
					unit: null
				}
			}
			dst_mac: {
				description: "The destination MAC address."
				required:    false
				type: string: {
					examples: ["00:1b:21:aa:bb:cc"]
				}
			}
			dst_net: {
				description: "The prefix length of the destination address's network."
				required:    false
				type: uint: {
					examples: [24]
					unit: null
				}
			}
			dst_port: {
				description: "The destination transport port."
				required:    false
				type: uint: {
					examples: [51000]
					unit: null
				}
			}
			dst_vlan: {
				description: "The VLAN ID after the flow left the observation point."
				required:    false
				type: uint: {
					examples: [200]
					unit: null
				}
			}
			etype: {
				description: "The EtherType of the flow's packets, such as `2048` for IPv4 and `34525` for IPv6."
				required:    false
				type: uint: {
					examples: [2048]
					unit: null
				}
			}
			forwarding_status: {
				description: "The forwarding status the exporter assigned to the flow."
				required:    false
				type: uint: {
					examples: [64]
					unit: null
				}
			}
			fragment_id: {
				description: "The IP fragment identification."
				required:    false
				type: uint: {
					examples: [54321]
					unit: null
				}
			}
			fragment_offset: {
				description: "The IP fragment offset."
				required:    false
				type: uint: {
					examples: [0]
					unit: null
				}
			}
			icmp_code: {
				description: "The ICMP code."
				required:    false
				type: uint: {
					examples: [0]
					unit: null
				}
			}
			icmp_type: {
				description: "The ICMP type."
				required:    false
				type: uint: {
					examples: [8]
					unit: null
				}
			}
			in_if: {
				description: "The SNMP index of the interface the flow came in on."
				required:    false
				type: uint: {
					examples: [1]
					unit: null
				}
			}
			ip_tos: {
				description: "The IP type of service."
				required:    false
				type: uint: {
					examples: [0]
					unit: null
				}
			}
			ip_ttl: {
				description: "The IP time to live."
				required:    false
				type: uint: {
					examples: [64]
					unit: null
				}
			}
			ipv6_flow_label: {
				description: "The IPv6 flow label."
				required:    false
				type: uint: {
					examples: [0]
					unit: null
				}
			}
			next_hop: {
				description: "The IP next hop address."
				required:    false
				type: string: {
					examples: ["192.0.2.254"]
				}
			}
			observation_domain_id: {
				description: "The observation domain the flow came from, for NetFlow v9 and IPFIX."
				required:    false
				type: uint: {
					examples: [1]
					unit: null
				}
			}
			out_if: {
				description: "The SNMP index of the interface the flow went out on."
				required:    false
				type: uint: {
					examples: [2]
					unit: null
				}
			}
			packets: {
				description: "The number of packets in the flow, before any sampling is accounted for."
				required:    false
				type: uint: {
					examples: [10]
					unit: null
				}
			}
			proto: {
				description: "The IP protocol number, such as `6` for TCP and `17` for UDP."
				required:    false
				type: uint: {
					examples: [6]
					unit: null
				}
			}
			sampler_address: {
				description: "The address of the exporter, or for sFlow, of the agent that sampled the flow."
				required:    true
				type: string: {
					examples: ["192.0.2.10"]
				}
			}
			sampling_rate: {
				description: "The sampling rate the exporter stated: one packet in this many was sampled."
				required:    false
				type: uint: {
					examples: [1000]
					unit: null
				}
			}
			sequence_num: {
				description: "The sequence number of the packet or sample the flow arrived in."
				required:    true
				type: uint: {
					examples: [42]
					unit: null
				}
			}
			src_addr: {
				description: "The source IP address."
				required:    false
				type: string: {
					examples: ["192.0.2.1"]
				}
			}
			src_as: {
				description: "The source BGP autonomous system number."
				required:    false
				type: uint: {
					examples: [64500]
					unit: null
				}
			}
			src_mac: {
				description: "The source MAC address."
				required:    false
				type: string: {
					examples: ["00:1b:21:aa:bb:cc"]
				}
			}
			src_net: {
				description: "The prefix length of the source address's network."
				required:    false
				type: uint: {
					examples: [24]
					unit: null
				}
			}
			src_port: {
				description: "The source transport port."
				required:    false
				type: uint: {
					examples: [443]
					unit: null
				}
			}
			src_vlan: {
				description: "The VLAN ID the flow was observed on."
				required:    false
				type: uint: {
					examples: [100]
					unit: null
				}
			}
			tcp_flags: {
				description: "The TCP flags seen in the flow's packets, ORed together."
				required:    false
				type: uint: {
					examples: [18]
					unit: null
				}
			}
			time_flow_end: {
				description: "When the flow's last packet was seen."
				required:    false
				type: timestamp: {}
			}
			time_flow_start: {
				description: "When the flow's first packet was seen."
				required:    false
				type: timestamp: {}
			}
			time_received: {
				description: "When the source received the datagram the flow arrived in."
				required:    true
				type: timestamp: {}
			}
			flow_type: {
				description: "The protocol the record arrived in."
				required:    true
				type: string: {
					enum: {
						netflow_v5: "NetFlow v5"
						netflow_v9: "NetFlow v9"
						ipfix:      "IPFIX"
						sflow_v5:   "sFlow v5"
					}
				}
			}
			host: {
				description: "The IP address of the exporter that sent the record."
				required:    true
				type: string: {
					examples: ["192.0.2.10"]
				}
			}
			source_type: {
				description: "The name of the source type."
				required:    true
				type: string: {
					examples: ["netflow"]
				}
			}
			timestamp: fields._current_timestamp
			"*": {
				description: """
					The `extra_fields`, each keyed by its `name`. A record that lacks an element
					leaves its field out.
					"""
				required: false
				type: "*": {}
			}
		}
	}

	examples: [
		{
			title: "A NetFlow v5 flow"
			configuration: {}
			input: """
				A NetFlow v5 datagram from 192.0.2.10 with one TCP flow from 192.0.2.1:443 to
				198.51.100.2:51000 of 10 packets and 1500 bytes.
				"""
			output: log: {
				flow_type:       "netflow_v5"
				time_received:   "2023-11-14T22:13:20.104Z"
				sampler_address: "192.0.2.10"
				sequence_num:    42
				time_flow_start: "2023-11-14T22:13:10Z"
				time_flow_end:   "2023-11-14T22:13:19Z"
				bytes:           1500
				packets:         10
				src_addr:        "192.0.2.1"
				dst_addr:        "198.51.100.2"
				etype:           2048
				proto:           6
				src_port:        443
				dst_port:        51000
				in_if:           1
				out_if:          2
				tcp_flags:       18
				host:            "192.0.2.10"
				source_type:     "netflow"
				timestamp:       "2023-11-14T22:13:20.104Z"
			}
		},
	]

	how_it_works: {
		protocols: {
			title: "Protocols"
			body:  """
				With `family` set to `netflow`, the default, the source reads NetFlow v5,
				[NetFlow v9](\(urls.rfc_3954)), and [IPFIX](\(urls.rfc_7011)) on one port, telling
				them apart by the version at the start of each datagram. With `family` set to
				`sflow`, it reads [sFlow v5](\(urls.sflow_v5)), which exporters send to a port of its
				own. Run one source for each.

				Whatever the protocol, each flow is converted to the same set of fields, so that flows
				from different exporters can be handled alike. The source makes NetFlow's
				uptime-relative times absolute, and applies the sampling rate the exporter stated.
				Decoding is done by [rustflow](\(urls.rustflow)).
				"""
		}
		templates: {
			title: "Templates"
			body: """
				NetFlow v9 and IPFIX exporters describe their records with templates, which they
				send periodically. Data that arrives before its template, such as right after Vector
				starts, cannot be decoded and is dropped until the template arrives; the
				`netflow_undecoded_sets_total` metric counts the data sets dropped this way. Templates
				are kept for each exporter's address and expire `template_timeout_secs` after they
				were last received.
				"""
		}
		extra_fields: {
			title: "Extra fields"
			body: """
				A flow has a fixed set of fields. To keep other information elements of NetFlow v9 and
				IPFIX data records, list them in `extra_fields`: an element of IANA's registry by
				its name, such as `ingressPhysicalInterface`, or any other element, such as a
				vendor's, by its `enterprise_number` and `id`, with the `name` to key it by and the
				`data_type` to decode it as.

				```yaml
				extra_fields:
				  - name: ingressPhysicalInterface
				  - name: ntopL7Protocol
				    enterprise_number: 35632
				    id: 80
				    data_type: unsigned16
				```

				Integers and floats are numbers, date-times are timestamps, and addresses and octet
				arrays are strings in their RFC 7373 textual form. NetFlow v5 and sFlow records have
				no information elements, so their flows have no extra fields.
				"""
		}
		options_records: {
			title: "Options records"
			body: """
				NetFlow v9 and IPFIX exporters also send options records, which describe the
				exporter rather than flows: sampler configurations, interface names, and so on. The
				source does not emit them as events. It keeps what they say for each exporter, and
				applies it to the flows that follow: a sampling rate an options record states for an
				observation domain or a sampler becomes the `sampling_rate` of its flows.
				"""
		}
	}

	telemetry: metrics: {
		component_errors_total:                       components.sources.internal_metrics.output.metrics.component_errors_total
		component_received_bytes_total:               components.sources.internal_metrics.output.metrics.component_received_bytes_total
		component_received_events_total:              components.sources.internal_metrics.output.metrics.component_received_events_total
		component_received_event_bytes_total:         components.sources.internal_metrics.output.metrics.component_received_event_bytes_total
		netflow_exporter_last_seen_timestamp_seconds: components.sources.internal_metrics.output.metrics.netflow_exporter_last_seen_timestamp_seconds
		netflow_flows_processed_total:                components.sources.internal_metrics.output.metrics.netflow_flows_processed_total
		netflow_parse_errors_total:                   components.sources.internal_metrics.output.metrics.netflow_parse_errors_total
		netflow_received_bytes_total:                 components.sources.internal_metrics.output.metrics.netflow_received_bytes_total
		netflow_received_packets_total:               components.sources.internal_metrics.output.metrics.netflow_received_packets_total
		netflow_undecoded_sets_total:                 components.sources.internal_metrics.output.metrics.netflow_undecoded_sets_total
		netflow_unknown_version_packets_total:        components.sources.internal_metrics.output.metrics.netflow_unknown_version_packets_total
	}
}
