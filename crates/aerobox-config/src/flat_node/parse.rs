use super::{FlatNode, FlatNodeBatch, normalize_tls_fingerprint};
use serde_json::{Map, Value};

pub fn parse_canonical_outbounds(content: &str) -> FlatNodeBatch {
    let trimmed = content.trim_start();
    let items = if trimmed.starts_with('[') {
        match serde_json::from_str::<Value>(trimmed) {
            Ok(Value::Array(arr)) => arr,
            _ => return invalid_content(),
        }
    } else if trimmed.starts_with('{') {
        match serde_json::from_str::<Value>(trimmed) {
            Ok(Value::Object(mut map)) => match map.remove("outbounds") {
                Some(Value::Array(arr)) => arr,
                Some(_) => return invalid_content(),
                None => vec![Value::Object(map)],
            },
            _ => return invalid_content(),
        }
    } else {
        return invalid_content();
    };

    let mut batch = FlatNodeBatch::default();
    for item in items {
        if !item.is_object() {
            *batch.ignored.entry("invalid_json_item".into()).or_insert(0) += 1;
            continue;
        }
        match canonical_outbound_to_flat(&item) {
            Ok(node) => batch.nodes.push(node),
            Err(reason) => *batch.ignored.entry(reason).or_insert(0) += 1,
        }
    }
    batch
}

fn invalid_content() -> FlatNodeBatch {
    let mut batch = FlatNodeBatch::default();
    batch.ignored.insert("invalid_json_content".into(), 1);
    batch
}

pub fn canonical_outbound_to_flat(value: &Value) -> Result<FlatNode, String> {
    let obj = value
        .as_object()
        .ok_or_else(|| "invalid_json_item".to_owned())?;

    let type_raw = obj
        .get("type")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_ascii_lowercase();
    let node_type = match type_raw.as_str() {
        "shadowsocks" => {
            let method = obj.get("method").and_then(Value::as_str).unwrap_or("");
            if method.starts_with("2022-") {
                "SHADOWSOCKS_2022"
            } else {
                "SHADOWSOCKS"
            }
        }
        "vmess" => "VMESS",
        "vless" => "VLESS",
        "trojan" => "TROJAN",
        "anytls" => "ANYTLS",
        "hysteria2" => "HYSTERIA2",
        "tuic" => "TUIC",
        "tsubasa" => "TSUBASA",
        "naive" => "NAIVE",
        "socks" => "SOCKS",
        "http" => "HTTP",
        _ => return Err("unsupported_json_type".into()),
    };

    let server =
        non_blank_string(Some(obj), "server").ok_or_else(|| "missing_json_endpoint".to_owned())?;
    let server_ports = comma_joined(obj.get("server_ports"));
    let port = if let Some(raw_port) = obj.get("server_port") {
        parse_exact_port(raw_port).ok_or_else(|| "invalid_node_option:server_port".to_owned())?
    } else if node_type == "HYSTERIA2" {
        first_port_from_list(server_ports.as_deref())
            .ok_or_else(|| "missing_json_endpoint".to_owned())?
    } else if node_type == "NAIVE" {
        443
    } else {
        return Err("missing_json_endpoint".into());
    };

    let up_mbps = if node_type == "HYSTERIA2"
        && let Some(raw) = obj.get("up_mbps").filter(|v| !v.is_null())
    {
        Some(
            parse_non_negative_exact_i32(raw)
                .ok_or_else(|| "unrepresentable_bandwidth".to_owned())?,
        )
    } else {
        None
    };
    let down_mbps = if node_type == "HYSTERIA2"
        && let Some(raw) = obj.get("down_mbps").filter(|v| !v.is_null())
    {
        Some(
            parse_non_negative_exact_i32(raw)
                .ok_or_else(|| "unrepresentable_bandwidth".to_owned())?,
        )
    } else {
        None
    };

    let tls_obj = obj.get("tls").and_then(Value::as_object);
    let reality_obj = tls_obj
        .and_then(|t| t.get("reality"))
        .and_then(Value::as_object);
    let utls_obj = tls_obj
        .and_then(|t| t.get("utls"))
        .and_then(Value::as_object);
    let ech_obj = tls_obj
        .and_then(|t| t.get("ech"))
        .and_then(Value::as_object);
    let transport = obj.get("transport").and_then(Value::as_object);
    let multiplex = obj.get("multiplex").and_then(Value::as_object);
    let brutal = multiplex
        .and_then(|m| m.get("brutal"))
        .and_then(Value::as_object);

    let mux_max_connections = read_optional_i32(multiplex, "max_connections")
        .ok_or_else(|| "invalid_node_option:multiplex.max_connections".to_owned())?;
    let mux_min_streams = read_optional_i32(multiplex, "min_streams")
        .ok_or_else(|| "invalid_node_option:multiplex.min_streams".to_owned())?;
    let mux_max_streams = read_optional_i32(multiplex, "max_streams")
        .ok_or_else(|| "invalid_node_option:multiplex.max_streams".to_owned())?;
    let mux_brutal_up_mbps = read_optional_i32(brutal, "up_mbps")
        .ok_or_else(|| "invalid_node_option:multiplex.brutal.up_mbps".to_owned())?;
    let mux_brutal_down_mbps = read_optional_i32(brutal, "down_mbps")
        .ok_or_else(|| "invalid_node_option:multiplex.brutal.down_mbps".to_owned())?;

    let obfs_obj = obj.get("obfs").and_then(Value::as_object);
    let headers_obj = obj.get("headers").and_then(Value::as_object);
    let ws_max_early_data = read_optional_i32(transport, "max_early_data")
        .ok_or_else(|| "invalid_node_option:transport.max_early_data".to_owned())?;

    let obfs_min_packet_size = if node_type == "HYSTERIA2" {
        read_optional_i32(obfs_obj, "min_packet_size")
            .ok_or_else(|| "invalid_node_option:obfs.min_packet_size".to_owned())?
    } else {
        None
    };
    let obfs_max_packet_size = if node_type == "HYSTERIA2" {
        read_optional_i32(obfs_obj, "max_packet_size")
            .ok_or_else(|| "invalid_node_option:obfs.max_packet_size".to_owned())?
    } else {
        None
    };
    let anytls_min_idle_session = if node_type == "ANYTLS" {
        read_optional_i32(Some(obj), "min_idle_session")
            .ok_or_else(|| "invalid_node_option:min_idle_session".to_owned())?
    } else {
        None
    };
    let tsubasa_paths = if node_type == "TSUBASA" {
        read_optional_i32(Some(obj), "paths")
            .ok_or_else(|| "invalid_node_option:paths".to_owned())?
    } else {
        None
    };
    let naive_insecure_concurrency = if node_type == "NAIVE" {
        read_optional_i32(Some(obj), "insecure_concurrency")
            .ok_or_else(|| "invalid_node_option:insecure_concurrency".to_owned())?
    } else {
        None
    };
    let http_version = if node_type == "HTTP" {
        read_optional_i32(Some(obj), "version")
            .ok_or_else(|| "invalid_node_option:version".to_owned())?
    } else {
        None
    };

    let naive_protocol = if node_type == "NAIVE" {
        Some(if opt_bool(Some(obj), "quic") == Some(true) {
            "quic".into()
        } else {
            "https".into()
        })
    } else {
        None
    };

    let transport_type = if naive_protocol.as_deref() == Some("quic") {
        Some("quic".into())
    } else {
        non_blank_string(transport, "type").map(|s| s.to_ascii_lowercase())
    };

    let xhttp_extra = if transport_type.as_deref() == Some("xhttp")
        && let Some(t) = transport
    {
        let raw = serde_json::to_string(&Value::Object(t.clone()))
            .map_err(|_| "invalid_node_option:transport".to_owned())?;
        crate::xhttp::parse_extra_json(&raw, false)
            .map_err(|_| "invalid_node_option:transport".to_owned())?
            .map(|v| {
                serde_json::to_string(&v).map_err(|_| "invalid_node_option:transport".to_owned())
            })
            .transpose()?
    } else {
        None
    };

    let (uot_enabled, uot_version) = read_udp_over_tcp(obj.get("udp_over_tcp"));

    let fingerprint = match utls_obj {
        Some(utls) if opt_bool(Some(utls), "enabled") == Some(false) => Some(String::new()),
        Some(utls) => Some(normalize_tls_fingerprint(
            non_blank_string(Some(utls), "fingerprint")
                .as_deref()
                .unwrap_or(""),
        )),
        None => None,
    };

    let reality_enabled = node_type != "NAIVE" && opt_bool(reality_obj, "enabled") == Some(true);

    let name = ["name", "ps", "tag"]
        .into_iter()
        .find_map(|key| non_blank_string(Some(obj), key))
        .unwrap_or_else(|| node_type.to_owned());

    let sni = if node_type == "TSUBASA" {
        non_blank_string(Some(obj), "sni")
    } else {
        non_blank_string(tls_obj, "server_name")
    };

    let transport_host = first_non_blank([
        comma_joined(transport.and_then(|t| t.get("host"))),
        extract_host_header(
            transport
                .and_then(|t| t.get("headers"))
                .and_then(Value::as_object),
        ),
        extract_host_header(headers_obj),
    ]);
    let transport_path = first_non_blank([
        non_blank_string(transport, "path"),
        if node_type == "HTTP" {
            non_blank_string(Some(obj), "path")
        } else {
            None
        },
    ]);
    let transport_headers = first_non_blank([
        non_empty_json_object(
            transport
                .and_then(|t| t.get("headers"))
                .and_then(Value::as_object),
        ),
        if node_type == "HTTP" {
            non_empty_json_object(headers_obj)
        } else {
            None
        },
    ]);

    Ok(FlatNode {
        name,
        node_type: node_type.into(),
        server,
        port,
        network: non_blank_string(Some(obj), "network"),
        bind_interface: non_blank_string(Some(obj), "bind_interface"),
        connect_timeout: non_blank_string(Some(obj), "connect_timeout"),
        tcp_fast_open: opt_bool(Some(obj), "tcp_fast_open"),
        tcp_multi_path: opt_bool(Some(obj), "tcp_multi_path"),
        udp_fragment: opt_bool(Some(obj), "udp_fragment"),
        network_strategy: non_blank_string(Some(obj), "network_strategy"),
        network_type: list_or_scalar_string(obj.get("network_type")),
        fallback_network_type: list_or_scalar_string(obj.get("fallback_network_type")),
        fallback_delay: non_blank_string(Some(obj), "fallback_delay"),
        disable_tcp_keep_alive: opt_bool(Some(obj), "disable_tcp_keep_alive"),
        tcp_keep_alive: non_blank_string(Some(obj), "tcp_keep_alive"),
        tcp_keep_alive_interval: non_blank_string(Some(obj), "tcp_keep_alive_interval"),
        uuid: non_blank_string(Some(obj), "uuid"),
        global_padding: opt_bool(Some(obj), "global_padding"),
        authenticated_length: opt_bool(Some(obj), "authenticated_length"),
        password: exact_non_empty_string(Some(obj), "password"),
        username: exact_non_empty_string(Some(obj), "username"),
        method: non_blank_string(Some(obj), "method"),
        flow: non_blank_string(Some(obj), "flow"),
        vless_encryption: if node_type == "VLESS" {
            exact_non_empty_string(Some(obj), "encryption")
        } else {
            None
        },
        security: if node_type == "VMESS" {
            non_blank_string(Some(obj), "security")
        } else {
            None
        },
        packet_encoding: if matches!(node_type, "VMESS" | "VLESS") {
            non_blank_string(Some(obj), "packet_encoding")
        } else {
            None
        },
        transport_type: transport_type.clone(),
        transport_host,
        transport_path,
        transport_method: non_blank_string(transport, "method"),
        transport_headers,
        transport_idle_timeout: non_blank_string(transport, "idle_timeout"),
        transport_ping_timeout: non_blank_string(transport, "ping_timeout"),
        grpc_permit_without_stream: opt_bool(transport, "permit_without_stream"),
        transport_service_name: non_blank_string(transport, "service_name"),
        ws_max_early_data,
        ws_early_data_header_name: non_blank_string(transport, "early_data_header_name"),
        xhttp_mode: if transport_type.as_deref() == Some("xhttp") {
            non_blank_string(transport, "mode")
        } else {
            None
        },
        xhttp_http_version: if transport_type.as_deref() == Some("xhttp") {
            non_blank_string(transport, "http_version")
        } else {
            None
        },
        xhttp_extra,
        tls: opt_bool(tls_obj, "enabled") == Some(true),
        sni,
        alpn: comma_joined(tls_obj.and_then(|t| t.get("alpn"))),
        allow_insecure: opt_bool(tls_obj, "insecure") == Some(true),
        tls_disable_sni: opt_bool(tls_obj, "disable_sni"),
        tls_handshake_timeout: non_blank_string(tls_obj, "handshake_timeout"),
        tls_min_version: non_blank_string(tls_obj, "min_version"),
        tls_max_version: non_blank_string(tls_obj, "max_version"),
        tls_cipher_suites: list_or_scalar_string(tls_obj.and_then(|t| t.get("cipher_suites"))),
        tls_curve_preferences: list_or_scalar_string(
            tls_obj.and_then(|t| t.get("curve_preferences")),
        ),
        tls_certificate: list_or_scalar_string(tls_obj.and_then(|t| t.get("certificate"))),
        tls_certificate_path: non_blank_string(tls_obj, "certificate_path"),
        tls_certificate_sha256: comma_joined(tls_obj.and_then(|t| t.get("certificate_sha256"))),
        tls_certificate_chain_sha256: comma_joined(
            tls_obj.and_then(|t| t.get("certificate_chain_sha256")),
        ),
        tls_certificate_public_key_sha256: list_or_scalar_string(
            tls_obj.and_then(|t| t.get("certificate_public_key_sha256")),
        ),
        tls_client_certificate: exact_list_or_scalar_string(
            tls_obj.and_then(|t| t.get("client_certificate")),
        ),
        tls_client_certificate_path: non_blank_string(tls_obj, "client_certificate_path"),
        tls_client_key: exact_list_or_scalar_string(tls_obj.and_then(|t| t.get("client_key"))),
        tls_client_key_path: non_blank_string(tls_obj, "client_key_path"),
        tls_fragment: opt_bool(tls_obj, "fragment"),
        tls_fragment_fallback_delay: non_blank_string(tls_obj, "fragment_fallback_delay"),
        tls_record_fragment: opt_bool(tls_obj, "record_fragment"),
        tls_kernel_tx: opt_bool(tls_obj, "kernel_tx"),
        tls_kernel_rx: opt_bool(tls_obj, "kernel_rx"),
        fingerprint,
        public_key: if reality_enabled {
            non_blank_string(reality_obj, "public_key")
        } else {
            None
        },
        short_id: if reality_enabled {
            non_blank_string(reality_obj, "short_id")
        } else {
            None
        },
        ech_enabled: opt_bool(ech_obj, "enabled"),
        ech_config: list_or_scalar_string(ech_obj.and_then(|e| e.get("config"))),
        ech_config_path: non_blank_string(ech_obj, "config_path"),
        ech_query_server_name: non_blank_string(ech_obj, "query_server_name"),
        plugin: non_blank_string(Some(obj), "plugin"),
        plugin_opts: non_blank_string(Some(obj), "plugin_opts"),
        udp_over_tcp_enabled: uot_enabled,
        udp_over_tcp_version: uot_version,
        obfs_type: if node_type == "HYSTERIA2" {
            non_blank_string(obfs_obj, "type")
        } else {
            None
        },
        obfs_password: if node_type == "HYSTERIA2" {
            exact_non_empty_string(obfs_obj, "password")
        } else {
            None
        },
        obfs_min_packet_size,
        obfs_max_packet_size,
        server_ports,
        hop_interval: non_blank_string(Some(obj), "hop_interval"),
        hop_interval_max: non_blank_string(Some(obj), "hop_interval_max"),
        hysteria2_disable_loss_compensation: if node_type == "HYSTERIA2" {
            opt_bool(Some(obj), "disable_loss_compensation")
        } else {
            None
        },
        up_mbps,
        down_mbps,
        mux_enabled: opt_bool(multiplex, "enabled"),
        mux_protocol: non_blank_string(multiplex, "protocol"),
        mux_max_connections,
        mux_min_streams,
        mux_max_streams,
        mux_padding: opt_bool(multiplex, "padding"),
        mux_brutal_enabled: opt_bool(brutal, "enabled"),
        mux_brutal_up_mbps,
        mux_brutal_down_mbps,
        congestion_control: first_non_blank([
            non_blank_string(Some(obj), "congestion_control"),
            non_blank_string(Some(obj), "quic_congestion_control"),
        ]),
        udp_relay_mode: non_blank_string(Some(obj), "udp_relay_mode"),
        udp_over_stream: opt_bool(Some(obj), "udp_over_stream"),
        zero_rtt_handshake: opt_bool(Some(obj), "zero_rtt_handshake"),
        heartbeat: non_blank_string(Some(obj), "heartbeat"),
        anytls_idle_session_check_interval: if node_type == "ANYTLS" {
            non_blank_string(Some(obj), "idle_session_check_interval")
        } else {
            None
        },
        anytls_idle_session_timeout: if node_type == "ANYTLS" {
            non_blank_string(Some(obj), "idle_session_timeout")
        } else {
            None
        },
        anytls_min_idle_session,
        anytls_client_metadata: if node_type == "ANYTLS" {
            exact_non_empty_string(Some(obj), "client_metadata")
        } else {
            None
        },
        anytls_disable_reuse: if node_type == "ANYTLS" {
            opt_bool(Some(obj), "disable_reuse")
        } else {
            None
        },
        tsubasa_obfs: if node_type == "TSUBASA" {
            opt_bool(Some(obj), "obfs")
        } else {
            None
        },
        tsubasa_obfs_mode: if node_type == "TSUBASA" {
            non_blank_string(Some(obj), "obfs_mode")
        } else {
            None
        },
        tsubasa_look: if node_type == "TSUBASA" {
            non_blank_string(Some(obj), "look")
        } else {
            None
        },
        tsubasa_fec: if node_type == "TSUBASA" {
            opt_bool(Some(obj), "fec")
        } else {
            None
        },
        tsubasa_paths,
        tsubasa_pq: if node_type == "TSUBASA" {
            opt_bool(Some(obj), "pq")
        } else {
            None
        },
        tsubasa_hop: if node_type == "TSUBASA" {
            non_blank_string(Some(obj), "hop")
        } else {
            None
        },
        tsubasa_also: if node_type == "TSUBASA" {
            match obj.get("also") {
                Some(Value::String(s)) => {
                    let t = s.trim();
                    (!t.is_empty()).then(|| t.to_string())
                }
                Some(Value::Array(arr)) => {
                    let parts: Vec<&str> = arr
                        .iter()
                        .filter_map(|v| v.as_str().map(str::trim))
                        .filter(|s| !s.is_empty())
                        .collect();
                    (!parts.is_empty()).then(|| parts.join(","))
                }
                _ => None,
            }
        } else {
            None
        },
        naive_protocol,
        naive_extra_headers: if node_type == "NAIVE" {
            non_empty_json_object(obj.get("extra_headers").and_then(Value::as_object))
        } else {
            None
        },
        naive_insecure_concurrency,
        naive_stream_receive_window: if node_type == "NAIVE" {
            non_blank_string(Some(obj), "stream_receive_window")
        } else {
            None
        },
        naive_quic_session_receive_window: if node_type == "NAIVE" {
            non_blank_string(Some(obj), "quic_session_receive_window")
        } else {
            None
        },
        http_version,
        http_disable_version_fallback: if node_type == "HTTP" {
            opt_bool(Some(obj), "disable_version_fallback")
        } else {
            None
        },
        http_idle_timeout: if node_type == "HTTP" {
            non_blank_string(Some(obj), "idle_timeout")
        } else {
            None
        },
        http_ping_timeout: if node_type == "HTTP" {
            non_blank_string(Some(obj), "ping_timeout")
        } else {
            None
        },
    })
}

fn read_udp_over_tcp(raw: Option<&Value>) -> (Option<bool>, Option<i32>) {
    match raw {
        Some(Value::Bool(b)) => (Some(*b), None),
        Some(Value::Object(obj)) => {
            let enabled = opt_bool(Some(obj), "enabled");
            if enabled == Some(false) {
                (Some(false), None)
            } else {
                let version = opt_i32(Some(obj), "version");
                (enabled.or_else(|| version.map(|_| true)), version)
            }
        }
        _ => (None, None),
    }
}

fn exact_non_empty_string(obj: Option<&Map<String, Value>>, key: &str) -> Option<String> {
    let val = obj?.get(key)?;
    let s = val.as_str()?;
    (!s.is_empty()).then(|| s.to_owned())
}

fn non_blank_string(obj: Option<&Map<String, Value>>, key: &str) -> Option<String> {
    let val = obj?.get(key)?;
    scalar_to_trimmed_string(val)
}

fn scalar_to_trimmed_string(val: &Value) -> Option<String> {
    match val {
        Value::String(s) => {
            let t = s.trim();
            (!t.is_empty()).then(|| t.to_owned())
        }
        Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

fn opt_bool(obj: Option<&Map<String, Value>>, key: &str) -> Option<bool> {
    obj?.get(key)?.as_bool()
}

/// Returns `None` ONLY when the key is present and non-null with a non-i32 value.
fn read_optional_i32(obj: Option<&Map<String, Value>>, key: &str) -> Option<Option<i32>> {
    let Some(map) = obj else {
        return Some(None);
    };
    let Some(val) = map.get(key) else {
        return Some(None);
    };
    if val.is_null() {
        return Some(None);
    }
    exact_i32(val).map(Some)
}

fn opt_i32(obj: Option<&Map<String, Value>>, key: &str) -> Option<i32> {
    exact_i32(obj?.get(key)?)
}

fn exact_i32(val: &Value) -> Option<i32> {
    let Value::Number(n) = val else {
        return None;
    };
    if let Some(i) = n.as_i64() {
        return i32::try_from(i).ok();
    }
    if let Some(u) = n.as_u64() {
        return i32::try_from(u).ok();
    }
    let f = n.as_f64()?;
    if f.is_finite() && f.fract() == 0.0 && f >= i32::MIN as f64 && f <= i32::MAX as f64 {
        Some(f as i32)
    } else {
        None
    }
}

fn parse_non_negative_exact_i32(val: &Value) -> Option<i32> {
    exact_i32(val).filter(|&v| v >= 0)
}

fn parse_exact_port(val: &Value) -> Option<i32> {
    match val {
        Value::Number(_) => exact_i32(val).filter(|&p| (1..=65535).contains(&p)),
        Value::String(s) => s
            .trim()
            .parse::<i32>()
            .ok()
            .filter(|&p| (1..=65535).contains(&p)),
        _ => None,
    }
}

fn first_port_from_list(server_ports: Option<&str>) -> Option<i32> {
    let first = server_ports?
        .split(',')
        .next()?
        .split(':')
        .next()?
        .split('-')
        .next()?;
    first
        .trim()
        .parse::<i32>()
        .ok()
        .filter(|&p| (1..=65535).contains(&p))
}

fn comma_joined(raw: Option<&Value>) -> Option<String> {
    join_list_or_scalar(raw, ",")
}

fn list_or_scalar_string(raw: Option<&Value>) -> Option<String> {
    join_list_or_scalar(raw, "\n")
}

fn join_list_or_scalar(raw: Option<&Value>, sep: &str) -> Option<String> {
    match raw? {
        Value::Null | Value::Object(_) => None,
        Value::Array(arr) => {
            let items: Vec<String> = arr
                .iter()
                .filter_map(|item| match item {
                    Value::String(s) => {
                        let t = s.trim();
                        (!t.is_empty()).then(|| t.to_owned())
                    }
                    Value::Number(n) => Some(n.to_string()),
                    Value::Bool(b) => Some(b.to_string()),
                    _ => None,
                })
                .collect();
            (!items.is_empty()).then(|| items.join(sep))
        }
        Value::String(s) => {
            let t = s.trim();
            (!t.is_empty()).then(|| t.to_owned())
        }
        Value::Number(n) => Some(n.to_string()),
        Value::Bool(b) => Some(b.to_string()),
    }
}

fn exact_list_or_scalar_string(raw: Option<&Value>) -> Option<String> {
    match raw? {
        Value::Array(arr) => {
            let items: Vec<&str> = arr
                .iter()
                .filter_map(Value::as_str)
                .filter(|s| !s.is_empty())
                .collect();
            (!items.is_empty()).then(|| items.join("\n"))
        }
        Value::String(s) => (!s.is_empty()).then(|| s.clone()),
        _ => None,
    }
}

fn non_empty_json_object(obj: Option<&Map<String, Value>>) -> Option<String> {
    let map = obj.filter(|m| !m.is_empty())?;
    serde_json::to_string(&Value::Object(map.clone())).ok()
}

fn extract_host_header(headers: Option<&Map<String, Value>>) -> Option<String> {
    let map = headers?;
    first_non_blank([comma_joined(map.get("Host")), comma_joined(map.get("host"))])
}

fn first_non_blank<const N: usize>(values: [Option<String>; N]) -> Option<String> {
    values.into_iter().flatten().find_map(|v| {
        let t = v.trim();
        (!t.is_empty()).then(|| t.to_owned())
    })
}
