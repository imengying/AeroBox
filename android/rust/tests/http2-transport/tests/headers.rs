use aerobox_http2_transport_check::{
    validate_transport_alpn, validate_websocket_headers, wrap_transport,
};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

fn config(kind: &str) -> Value {
    json!({"kind":kind, "host":["one.example", "two.example:8443"], "path":"/tunnel", "headers":{"X-Route":["one", "two"]}, "protocol":null})
}

#[tokio::test]
async fn http1_and_upgrade_write_repeated_headers_and_one_selected_host() {
    for kind in ["http1", "http_upgrade"] {
        let (io, mut peer) = tokio::io::duplex(1024);
        let server = tokio::spawn(async move {
            let mut bytes = Vec::new();
            while !bytes.ends_with(b"\r\n\r\n") {
                bytes.push(peer.read_u8().await.unwrap());
            }
            let request = String::from_utf8(bytes).unwrap();
            assert_eq!(request.matches("Host: ").count(), 1);
            assert!(
                request.contains("Host: one.example\r\n")
                    || request.contains("Host: two.example:8443\r\n")
            );
            assert!(request.contains("X-Route: one\r\nX-Route: two\r\n"));
            let response = if kind == "http1" {
                "HTTP/1.1 200 OK\r\n\r\nreply"
            } else {
                "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\nreply"
            };
            peer.write_all(response.as_bytes()).await.unwrap();
        });
        let mut stream = wrap_transport(config(kind), io).await.unwrap();
        let mut result = Vec::new();
        stream.read_to_end(&mut result).await.unwrap();
        assert_eq!(result, b"reply");
        server.await.unwrap();
    }
}

#[tokio::test]
async fn http2_preserves_repeated_header_values_in_the_hpack_request() {
    let (io, peer) = tokio::io::duplex(8192);
    let server = tokio::spawn(async move {
        let mut connection = h2::server::handshake(peer).await.unwrap();
        let (request, mut reply) = connection.accept().await.unwrap().unwrap();
        assert!(matches!(
            request.uri().authority().map(|a| a.as_str()),
            Some("one.example" | "two.example:8443")
        ));
        assert_eq!(
            request
                .headers()
                .get_all("x-route")
                .iter()
                .map(|v| v.to_str().unwrap())
                .collect::<Vec<_>>(),
            ["one", "two"]
        );
        let mut send = reply.send_response(http::Response::new(()), false).unwrap();
        send.send_data(bytes::Bytes::from_static(b"reply"), true)
            .unwrap();
        let _request = request;
        let _send = send;
        while connection.accept().await.is_some() {}
    });
    let mut stream = wrap_transport(config("http2"), io).await.unwrap();
    let mut reply = [0; 5];
    stream.read_exact(&mut reply).await.unwrap();
    assert_eq!(&reply, b"reply");
    drop(stream);
    server.abort();
}

#[test]
fn websocket_headers_accept_repeats_without_weakening_handshake_validation() {
    for early in [false, true] {
        validate_websocket_headers(
            json!({"Host":"edge.example", "X-Route":["one", "two"]}),
            early,
        )
        .unwrap();
        for bad in [
            json!({"Host":["one.example", "two.example"]}),
            json!({"Host":"one.example", "host":"two.example"}),
            json!({"Host":"one.example", "X-Route":["good", "bad\r\nInjected: yes"]}),
            json!({"Host":"one.example", "Connection":"Upgrade"}),
            json!({"Host":"one.example", "X-Route":vec!["value"; 40]}),
        ] {
            assert!(
                validate_websocket_headers(bad.clone(), early).is_err(),
                "{bad}"
            );
        }
    }
    assert!(
        validate_websocket_headers(
            json!({"Host":"one.example", "sec-websocket-protocol":["one","two"]}),
            true
        )
        .is_err()
    );
}

#[test]
fn grpc_ping_option_is_decoded_and_rejected_for_other_transports() {
    for kind in ["grpc", "http2", "http1", "http_upgrade"] {
        for permit in [false, true] {
            let mut value = config(kind);
            value["permit_without_stream"] = permit.into();
            let config: aerobox_http2_transport_check::stream_transport::Config<()> =
                serde_json::from_value(value).unwrap();
            assert_eq!(config.permit_without_stream, permit);
            assert_eq!(config.validate().is_ok(), kind == "grpc" || !permit);
        }
    }
}

#[test]
fn h2_timers_and_grpc_service_names_require_the_matching_transport() {
    use aerobox_http2_transport_check::{dial_options::DialDuration, stream_transport::Config};
    use std::time::Duration;
    for kind in ["grpc", "http2", "http1", "http_upgrade"] {
        for seconds in [0, 1] {
            let mut value: Config<()> = serde_json::from_value(config(kind)).unwrap();
            value.idle_timeout = Some(DialDuration(Duration::from_secs(seconds)));
            assert_eq!(
                value.validate().is_ok(),
                seconds == 0 || matches!(kind, "grpc" | "http2")
            );
            value.idle_timeout = None;
            value.ping_timeout = Some(DialDuration(Duration::from_secs(seconds)));
            assert_eq!(
                value.validate().is_ok(),
                seconds == 0 || matches!(kind, "grpc" | "http2")
            );
        }
        let mut value: Config<()> = serde_json::from_value(config(kind)).unwrap();
        value.service_name = "GunService".into();
        assert_eq!(value.validate().is_ok(), kind == "grpc");
    }
}

#[test]
fn negotiated_alpn_must_match_the_http_framing() {
    for kind in ["grpc", "http2", "http1", "http_upgrade"] {
        for alpn in [
            None,
            Some(b"http/1.1".as_slice()),
            Some(b"h2".as_slice()),
            Some(b"h3".as_slice()),
            Some(b"".as_slice()),
            Some(b"HTTP/1.1".as_slice()),
        ] {
            let valid = if matches!(kind, "grpc" | "http2") {
                alpn == Some(b"h2".as_slice())
            } else {
                alpn.is_none() || alpn == Some(b"http/1.1".as_slice())
            };
            let result = validate_transport_alpn(config(kind), alpn);
            assert_eq!(result.is_ok(), valid, "kind={kind}, ALPN={alpn:?}");
            if let Err(error) = result {
                assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
            }
        }
    }
}

#[tokio::test]
async fn http_proxy_uses_negotiated_h2_or_allowed_h1_fallback() {
    use aerobox_http2_transport_check::{
        config::HttpVersion, connect_http_proxy, http_proxy::HttpClientOptions,
    };
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        for (version, fallback, alpn, h2) in [
            (HttpVersion::H1, false, None, false),
            (HttpVersion::H1, false, Some(b"http/1.1".as_slice()), false),
            (HttpVersion::H2, true, None, false),
            (HttpVersion::H2, true, Some(b"http/1.1".as_slice()), false),
            (HttpVersion::H2, true, Some(b"h2".as_slice()), true),
            (HttpVersion::H2, false, Some(b"h2".as_slice()), true),
        ] {
            let (io, mut peer) = tokio::io::duplex(8192);
            let server = tokio::spawn(async move {
                if h2 {
                    let mut connection = h2::server::handshake(peer).await.unwrap();
                    let (request, mut response) = connection.accept().await.unwrap().unwrap();
                    assert_eq!(request.method(), http::Method::CONNECT);
                    assert_eq!(request.uri().authority().unwrap(), "target.test:443");
                    let mut send = response
                        .send_response(http::Response::new(()), false)
                        .unwrap();
                    send.send_data(bytes::Bytes::from_static(b"R"), true)
                        .unwrap();
                    let _request = request;
                    while connection.accept().await.is_some() {}
                } else {
                    let mut request = Vec::new();
                    while !request.ends_with(b"\r\n\r\n") {
                        request.push(peer.read_u8().await.unwrap());
                    }
                    assert!(request.starts_with(b"CONNECT target.test:443 HTTP/1.1\r\n"));
                    peer.write_all(b"HTTP/1.1 200 OK\r\n\r\nR").await.unwrap();
                }
            });
            let mut result = connect_http_proxy(
                version,
                HttpClientOptions {
                    alpn_fallback: fallback,
                    ..Default::default()
                },
                alpn,
                io,
            )
            .await
            .unwrap();
            let mut reply = result.early_data.take().unwrap_or_default();
            if reply.is_empty() {
                reply.push(result.client_stream.read_u8().await.unwrap());
            }
            assert_eq!(reply, b"R");
            drop(result);
            server.abort();
        }
        for (fallback, alpn) in [
            (false, None),
            (false, Some(b"http/1.1".as_slice())),
            (true, Some(b"h3".as_slice())),
        ] {
            let (io, mut peer) = tokio::io::duplex(8192);
            let error = connect_http_proxy(
                HttpVersion::H2,
                HttpClientOptions {
                    alpn_fallback: fallback,
                    ..Default::default()
                },
                alpn,
                io,
            )
            .await
            .err()
            .unwrap();
            assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
            assert_eq!(
                peer.read(&mut [0]).await.unwrap(),
                0,
                "invalid ALPN must send no CONNECT bytes"
            );
        }
    })
    .await
    .unwrap();
}
