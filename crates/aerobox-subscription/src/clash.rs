use crate::{
    SUPPORTED_PROTOCOLS, number, quic, ss_plugin, tls, transport_keepalive, validate_server, xhttp,
};
use anyhow::{Context, Result, bail, ensure};
use serde_json::{Value, json};

fn single_transport_text<'a>(value: &'a Value, field: &str) -> Result<&'a str> {
    value
        .as_str()
        .or_else(|| {
            let values = value.as_array()?;
            (values.len() == 1).then(|| values[0].as_str()).flatten()
        })
        .with_context(|| format!("{field} 须为文本或仅含一个文本的列表"))
}

fn http_host_strings(value: &Value, field: &str) -> Result<Vec<String>> {
    match value {
        Value::String(value) => Ok(if value.is_empty() {
            vec![]
        } else {
            vec![value.clone()]
        }),
        Value::Array(values) => values
            .iter()
            .map(|value| {
                value
                    .as_str()
                    .map(str::to_owned)
                    .with_context(|| format!("{field} 须为文本或文本列表"))
            })
            .collect(),
        _ => bail!("{field} 须为文本或文本列表"),
    }
}

fn http_hosts(transport: &mut Value, value: &Value) -> Result<()> {
    let hosts = http_host_strings(value, "Clash HTTP host")?;
    if !hosts.is_empty() {
        if let Some(existing) = transport.get("host") {
            ensure!(
                http_host_strings(existing, "Clash HTTP host")? == hosts,
                "Clash HTTP host 与 headers.Host 不能设置不同的服务器名"
            );
        }
        transport["host"] = if hosts.len() == 1 {
            hosts[0].clone().into()
        } else {
            hosts.into()
        };
    }
    Ok(())
}

pub(crate) fn parse(v: &Value) -> Result<Value> {
    v.as_object().context("Clash 节点 须为对象")?;
    if let Some(detour) = v.get("detour") {
        ensure!(
            detour.as_str().is_some_and(str::is_empty),
            "不支持代理链 detour"
        );
    }
    let typ = match v["type"].as_str().unwrap_or("") {
        "ss" | "shadowsocks" => "shadowsocks",
        "socks5" => "socks",
        "hy2" => "hysteria2",
        "naive+https" | "naive+quic" => "naive",
        "https" => "http",
        t => t,
    };
    ensure!(
        SUPPORTED_PROTOCOLS.contains(&typ),
        "不支持的 Clash 协议: {typ}"
    );
    const DIAL_ALIASES: [(&str, &str); 10] = [
        ("udp-fragment", "udp_fragment"),
        ("interface-name", "bind_interface"),
        ("connect-timeout", "connect_timeout"),
        ("disable-tcp-keep-alive", "disable_tcp_keep_alive"),
        ("tcp-keep-alive", "tcp_keep_alive"),
        ("tcp-keep-alive-interval", "tcp_keep_alive_interval"),
        ("network-strategy", "network_strategy"),
        ("network-type", "network_type"),
        ("fallback-network-type", "fallback_network_type"),
        ("fallback-delay", "fallback_delay"),
    ];
    let tls_enabled = v["tls"] == true
        || v["type"] == "https"
        || ["trojan", "hysteria2", "tuic", "anytls", "naive"].contains(&typ);
    ensure!(
        v.get("tls").is_none_or(Value::is_boolean),
        "Clash tls 参数须为开关"
    );
    ensure!(
        v.get("udp").is_none_or(Value::is_boolean),
        "Clash udp 参数须为开关"
    );
    ensure!(
        v.get("network").is_none_or(Value::is_string),
        "Clash network 参数须为文本"
    );
    if typ == "naive" {
        ensure!(
            v.get("quic").is_none_or(Value::is_boolean),
            "Clash quic 参数须为开关"
        );
    }
    let mut n = json!({"type": typ, "tag": v["name"]});
    if typ == "shadowsocks" {
        ss_plugin::clash(v, &mut n)?;
    }
    n["server"] = v["server"].clone();
    n["server_port"] = if v.get("port").is_none() && typ == "naive" {
        json!(443)
    } else {
        json!(number(&v["port"]))
    };
    quic::clash(v, typ, &mut n)?;
    if typ == "socks"
        && let Some(version) = v.get("version")
    {
        ensure!(
            matches!(version, Value::Number(n) if n.as_u64() == Some(5))
                || matches!(version.as_str(), Some("" | "5")),
            "SOCKS 仅支持 SOCKS5"
        );
    }
    if typ == "http" {
        ensure!(
            v.get("http-version").is_none() || v.get("version").is_none(),
            "Clash 节点重复设置 version"
        );
        if let Some(version) = v.get("http-version").or_else(|| v.get("version")) {
            n["version"] = version.clone();
        }
        for (source, target) in [
            ("disable-version-fallback", "disable_version_fallback"),
            ("headers", "headers"),
            ("path", "path"),
            ("idle-timeout", "idle_timeout"),
            ("ping-timeout", "ping_timeout"),
        ] {
            if let Some(value) = v.get(source) {
                n[target] = value.clone();
            }
        }
    }
    for (alias, field) in [("tfo", "tcp_fast_open"), ("mptcp", "tcp_multi_path")] {
        ensure!(
            v.get(alias).is_none() || v.get(field).is_none(),
            "Clash 节点重复设置 {field}"
        );
        if let Some(value) = v.get(alias).or_else(|| v.get(field)) {
            ensure!(value.is_boolean(), "Clash {alias} 须为开关");
            n[field] = value.clone();
        }
    }
    if typ == "hysteria2"
        && let Some(disabled) = v.get("disable-loss-compensation")
    {
        n["disable_loss_compensation"] = disabled.clone();
    }
    if typ == "vless"
        && let Some(encryption) = v.get("encryption")
    {
        n["encryption"] = encryption.clone();
    }
    if typ == "anytls" {
        if let Some(disable_reuse) = v.get("disable-reuse") {
            n["disable_reuse"] = disable_reuse.clone();
        }
        if let Some(metadata) = v.get("client-metadata") {
            n["client_metadata"] = metadata.clone();
        }
        for (source, target) in [
            ("idle-session-check-interval", "idle_session_check_interval"),
            ("idle-session-timeout", "idle_session_timeout"),
            ("min-idle-session", "min_idle_session"),
        ] {
            if let Some(value) = v.get(source) {
                n[target] = if target == "min_idle_session" {
                    value.clone()
                } else {
                    let seconds = value
                        .as_u64()
                        .with_context(|| format!("Clash {source} 须为非负整数秒"))?;
                    format!("{seconds}s").into()
                };
            }
        }
    }
    for (alias, field) in DIAL_ALIASES {
        ensure!(
            v.get(alias).is_none() || v.get(field).is_none(),
            "Clash 节点重复设置 {field}"
        );
        if let Some(value) = v.get(alias).or_else(|| v.get(field)) {
            n[field] = value.clone();
        }
    }
    if typ == "naive" {
        // Naive is HTTP/2 by default; `quic: true` switches it to HTTP/3.
        let quic = v["quic"] == true || v["type"] == "naive+quic";
        if quic {
            n["quic"] = json!(true);
        }
        if let Some(window) = v.get("quic-session-receive-window") {
            n["quic_session_receive_window"] = window.clone();
        }
        if let Some(window) = v.get("stream-receive-window") {
            n["stream_receive_window"] = window.clone();
        }
        if let Some(concurrency) = v.get("insecure-concurrency") {
            n["insecure_concurrency"] = concurrency.clone();
        }
        ensure!(
            v.get("extra-headers").is_none() || v.get("extra_headers").is_none(),
            "Clash 节点重复设置 extra_headers"
        );
        if let Some(headers) = v.get("extra-headers").or_else(|| v.get("extra_headers")) {
            n["extra_headers"] = headers.clone();
        }
        ensure!(
            v.get("quic-congestion-control").is_none() || v.get("congestion-controller").is_none(),
            "Clash 节点重复设置 congestion_control"
        );
        if let Some(value) = v.get("quic-congestion-control") {
            n["quic_congestion_control"] = value.clone();
        }
    }
    if matches!(
        typ,
        "shadowsocks"
            | "trojan"
            | "anytls"
            | "hysteria2"
            | "tuic"
            | "tsubasa"
            | "naive"
            | "socks"
            | "http"
    ) && let Some(value) = v.get("password")
    {
        n["password"] = value.clone();
    }
    if typ == "tsubasa" {
        if let Some(obfs) = v.get("obfs") {
            ensure!(obfs.is_boolean(), "Clash obfs 参数须为开关");
            n["obfs"] = obfs.clone();
        }
        ensure!(
            v.get("obfs-mode").is_none() || v.get("obfs_mode").is_none(),
            "Clash 节点重复设置 obfs_mode"
        );
        if let Some(mode) = v.get("obfs-mode").or_else(|| v.get("obfs_mode")) {
            n["obfs_mode"] = mode.clone();
        }
        if let Some(look) = v.get("look") {
            n["look"] = look.clone();
        }
        if let Some(sni) = v.get("sni").or_else(|| v.get("servername")) {
            n["sni"] = sni.clone();
        }
        if let Some(fec) = v.get("fec") {
            ensure!(fec.is_boolean(), "Clash fec 参数须为开关");
            n["fec"] = fec.clone();
        }
        if let Some(paths) = v.get("paths") {
            n["paths"] = paths.clone();
        }
        if let Some(pq) = v.get("pq") {
            ensure!(pq.is_boolean(), "Clash pq 参数须为开关");
            n["pq"] = pq.clone();
        }
        if let Some(hop) = v.get("hop").or_else(|| v.get("hop-interval")) {
            n["hop"] = hop.clone();
        }
        if let Some(also) = v.get("also") {
            n["also"] = aerobox_config::tsubasa::also_text(also)?.into();
        }
        if let Some(ports) = v.get("ports") {
            n["ports"] = aerobox_config::tsubasa::ports_text(ports)?.into();
        }
    }
    if matches!(typ, "naive" | "socks" | "http")
        && let Some(value) = v.get("username")
    {
        n["username"] = value.clone();
    }
    if matches!(typ, "vmess" | "vless" | "tuic")
        && let Some(value) = v.get("uuid")
    {
        n["uuid"] = value.clone();
    }
    if typ == "vless"
        && let Some(value) = v.get("flow")
    {
        n["flow"] = value.clone();
    }
    if matches!(typ, "hysteria2" | "tuic" | "naive")
        && let Some(value) = v.get("congestion-controller")
    {
        n["congestion_control"] = value.clone();
    }
    if typ == "tuic"
        && let Some(value) = v.get("udp-relay-mode")
    {
        n["udp_relay_mode"] = value.clone();
    }
    if matches!(typ, "vmess" | "vless") {
        for from in ["packet-encoding", "packet_encoding"] {
            if let Some(value) = v.get(from) {
                ensure!(
                    n.get("packet_encoding").is_none(),
                    "Clash 节点重复设置 UDP 编码"
                );
                n["packet_encoding"] = value.clone();
            }
        }
    }
    if typ == "vmess" {
        for (from, to) in [
            ("global-padding", "global_padding"),
            ("authenticated-length", "authenticated_length"),
        ] {
            if let Some(value) = v.get(from) {
                n[to] = value.clone();
            }
        }
    }
    if typ == "shadowsocks" {
        n["method"] = v["cipher"].clone();
    }
    if matches!(typ, "shadowsocks" | "anytls" | "socks" | "naive") {
        ensure!(
            v.get("udp-over-tcp").is_none() || v.get("udp_over_tcp").is_none(),
            "Clash 节点重复设置 udp-over-tcp"
        );
        let uot = v.get("udp-over-tcp").or_else(|| v.get("udp_over_tcp"));
        if let Some(uot) = uot {
            let enabled = match uot {
                Value::Bool(enabled) => *enabled,
                Value::Object(options) => match options.get("enabled") {
                    Some(value) => value
                        .as_bool()
                        .context("Clash udp-over-tcp.enabled 须为开关")?,
                    None => options.contains_key("version"),
                },
                _ => bail!("Clash udp-over-tcp 须为开关或对象"),
            };
            if enabled {
                let version = uot.get("version");
                let separate = v.get("udp-over-tcp-version");
                ensure!(
                    version.is_none() || separate.is_none(),
                    "Clash 节点重复设置 udp-over-tcp version"
                );
                n["udp_over_tcp"] = match version.or(separate) {
                    Some(version) => json!({"enabled": true, "version": version}),
                    None => true.into(),
                };
            } else if uot == false || uot["enabled"] == false {
                n["udp_over_tcp"] = false.into();
            }
        }
    }
    if matches!(typ, "shadowsocks" | "vmess" | "vless" | "trojan")
        && let Some(mux) = v.get("smux")
    {
        mux.as_object().context("Clash smux 须为对象")?;
        let mut options = json!({});
        for (from, to) in [
            ("enabled", "enabled"),
            ("protocol", "protocol"),
            ("max-connections", "max_connections"),
            ("min-streams", "min_streams"),
            ("max-streams", "max_streams"),
            ("padding", "padding"),
        ] {
            if let Some(value) = mux.get(from) {
                options[to] = value.clone();
            }
        }
        if let Some(brutal) = mux.get("brutal-opts").or_else(|| mux.get("brutal_opts")) {
            brutal
                .as_object()
                .context("Clash smux.brutal-opts 须为对象")?;
            let mut brutal_out = json!({});
            if let Some(enabled) = brutal.get("enabled") {
                brutal_out["enabled"] = enabled.clone();
            }
            for (aliases, target) in [
                (["up-mbps", "up_mbps", "up"].as_slice(), "up_mbps"),
                (["down-mbps", "down_mbps", "down"].as_slice(), "down_mbps"),
            ] {
                for alias in aliases {
                    if let Some(value) = brutal.get(*alias) {
                        ensure!(
                            brutal_out.get(target).is_none(),
                            "Clash smux.brutal-opts 重复设置 {target}"
                        );
                        brutal_out[target] = value.clone();
                    }
                }
            }
            options["brutal"] = brutal_out;
        }
        n["multiplex"] = options;
    }
    if v["udp"] == false {
        n["network"] = json!("tcp");
    }
    if typ == "vmess" {
        if let Some(cipher) = v.get("cipher") {
            ensure!(cipher.is_string(), "Clash cipher 须为文本");
        }
        n["security"] = json!(
            v["cipher"]
                .as_str()
                .filter(|v| !v.is_empty())
                .unwrap_or("auto")
        );
    }
    if tls_enabled {
        ensure!(
            v.get("skip-cert-verify").is_none_or(Value::is_boolean),
            "Clash skip-cert-verify 须为开关"
        );
        for field in ["servername", "sni", "client-fingerprint"] {
            ensure!(
                v.get(field).is_none_or(Value::is_string),
                "Clash {field} 须为文本"
            );
        }
        let mut tls_obj = json!({"enabled": true});
        if let Some(value) = v.get("handshake-timeout") {
            tls_obj["handshake_timeout"] = if let Some(seconds) = value.as_u64() {
                format!("{seconds}s").into()
            } else {
                value.clone()
            };
        }
        if typ == "tuic"
            && let Some(value) = v.get("disable-sni")
        {
            ensure!(value.is_boolean(), "Clash disable-sni 须为开关");
            tls_obj["disable_sni"] = value.clone();
        }
        for (from, to) in [
            ("servername", "server_name"),
            ("sni", "server_name"),
            ("skip-cert-verify", "insecure"),
            ("alpn", "alpn"),
        ] {
            if let Some(value) = v.get(from) {
                if to == "server_name" {
                    if value == "" {
                        continue;
                    }
                    ensure!(
                        tls_obj.get(to).is_none_or(|previous| previous == value),
                        "Clash servername 与 sni 不能设置不同的服务器名"
                    );
                }
                tls_obj[to] = value.clone();
            }
        }
        tls::copy_optional(v, &mut tls_obj, false, "Clash 节点")?;
        tls::clash(v, &mut tls_obj)?;
        if let Some(ech) = v.get("ech-opts") {
            ech.as_object().context("Clash ech-opts 须为对象")?;
            let mut options =
                json!({"enabled": ech.get("enable").cloned().unwrap_or(json!(false))});
            for (from, to) in [
                ("config", "config"),
                ("config-path", "config_path"),
                ("query-server-name", "query_server_name"),
            ] {
                if let Some(value) = ech.get(from) {
                    options[to] = if from == "config" {
                        let text = value
                            .as_str()
                            .context("Clash ech-opts.config 须为 Base64 文本")?;
                        tls::config_pem(text, "Clash ech-opts.config")?.into()
                    } else {
                        value.clone()
                    };
                }
            }
            tls_obj["ech"] = options;
        }
        if let Some(fp) = v.get("client-fingerprint").filter(|value| *value != "") {
            tls_obj["utls"] = json!({"enabled": true, "fingerprint": fp});
        }
        if let Some(r) = v.get("reality-opts") {
            r.as_object().context("Clash reality-opts 须为对象")?;
            tls_obj["reality"] = json!({"enabled": true, "public_key": r["public-key"]});
            if let Some(short_id) = r.get("short-id") {
                tls_obj["reality"]["short_id"] = short_id.clone();
            }
            ensure!(
                r.get("mldsa65-verify").is_none() || r.get("mldsa65_verify").is_none(),
                "Clash reality-opts 重复设置 mldsa65_verify"
            );
            if let Some(verify) = r
                .get("mldsa65-verify")
                .or_else(|| r.get("mldsa65_verify"))
                .filter(|value| *value != "")
            {
                tls_obj["reality"]["mldsa65_verify"] = verify.clone();
            }
        }
        n["tls"] = tls_obj;
    }
    match v["network"].as_str().unwrap_or("") {
        "" | "tcp" => {}
        "ws" => {
            if let Some(options) = v.get("ws-opts") {
                options.as_object().context("Clash ws-opts 须为对象")?;
            }
            n["transport"] = json!({"type": "ws"});
            if let Some(path) = v["ws-opts"].get("path") {
                let path = path.as_str().context("Clash ws-opts.path 须为文本")?;
                if !path.is_empty() {
                    n["transport"]["path"] = path.into();
                }
            }
            if let Some(h) = v["ws-opts"].get("headers") {
                n["transport"]["headers"] = h.clone();
            }
            for (from, to) in [
                ("max-early-data", "max_early_data"),
                ("early-data-header-name", "early_data_header_name"),
            ] {
                if let Some(value) = v["ws-opts"].get(from) {
                    n["transport"][to] = value.clone();
                }
            }
        }
        "grpc" => {
            if let Some(options) = v.get("grpc-opts") {
                options.as_object().context("Clash grpc-opts 须为对象")?;
            }
            let mut transport = json!({"type": "grpc"});
            if let Some(service_name) = v["grpc-opts"].get("grpc-service-name") {
                transport["service_name"] = service_name.clone();
            }
            transport_keepalive(&v["grpc-opts"], &mut transport, "Clash grpc-opts")?;
            transport_keepalive(v, &mut transport, "Clash 节点")?;
            n["transport"] = transport;
        }
        network @ ("http" | "h2") => {
            let mut transport = json!({"type": "http"});
            let options = &v[if network == "h2" {
                "h2-opts"
            } else {
                "http-opts"
            }];
            if !options.is_null() {
                options.as_object().context("Clash HTTP 传输 须为对象")?;
            }
            if let Some(path) = options.get("path") {
                let path = single_transport_text(path, "Clash HTTP path")?;
                if !path.is_empty() {
                    transport["path"] = json!(path);
                }
            }
            if let Some(method) = options.get("method") {
                let method = method.as_str().context("Clash HTTP method 须为文本")?;
                if !method.is_empty() {
                    transport["method"] = method.into();
                }
            }
            if network == "http" && transport.get("method").is_none() {
                transport["method"] = "GET".into();
            }
            if let Some(headers) = options.get("headers") {
                let headers = headers.as_object().context("Clash HTTP headers 须为对象")?;
                let mut extra = headers.clone();
                // The transport exposes Host separately from other headers.
                for (name, value) in headers {
                    if name.eq_ignore_ascii_case("host") {
                        http_hosts(&mut transport, value)?;
                        extra.remove(name);
                    }
                }
                if !extra.is_empty() {
                    transport["headers"] = json!(extra);
                }
            }
            if let Some(host) = options.get("host") {
                http_hosts(&mut transport, host)?;
            }
            transport_keepalive(options, &mut transport, "Clash HTTP 传输")?;
            n["transport"] = transport;
        }
        "httpupgrade" => {
            if let Some(options) = v.get("http-opts") {
                options.as_object().context("Clash HTTPUpgrade 须为对象")?;
                if let Some(headers) = options.get("headers") {
                    headers
                        .as_object()
                        .context("Clash HTTPUpgrade headers 须为对象")?;
                }
            }
            let mut transport = json!({"type": "httpupgrade"});
            if let Some(path) = v["http-opts"].get("path") {
                let path = single_transport_text(path, "Clash HTTPUpgrade path")?;
                if !path.is_empty() {
                    transport["path"] = path.into();
                }
            }
            if let Some(host) = v["http-opts"]["headers"].get("Host") {
                let host = single_transport_text(host, "Clash HTTPUpgrade Host")?;
                if !host.is_empty() {
                    transport["host"] = host.into();
                }
            }
            n["transport"] = transport;
        }
        "xhttp" => n["transport"] = xhttp::clash(&v["xhttp-opts"])?,
        "quic" => n["transport"] = json!({"type": "quic"}),
        other => bail!("不支持的 Clash 传输: {other}"),
    }
    if typ == "hysteria2" {
        let mut obfs = serde_json::Map::new();
        for (key, field) in [
            ("obfs", "type"),
            ("obfs-password", "password"),
            ("obfs-min-packet-size", "min_packet_size"),
            ("obfs-max-packet-size", "max_packet_size"),
        ] {
            if let Some(value) = v.get(key) {
                obfs.insert(field.into(), value.clone());
            }
        }
        if !obfs.is_empty() {
            n["obfs"] = obfs.into();
        }
    }
    validate_server(&n)?;
    Ok(n)
}
