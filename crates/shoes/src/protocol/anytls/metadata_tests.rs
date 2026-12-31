use super::{anytls_client_handler, anytls_client_pool, anytls_padding};
fn anytls_handler(
    metadata: &str,
    disable_reuse: bool,
) -> io::Result<anytls_client_handler::AnyTlsClientHandler> {
    anytls_client_handler::AnyTlsClientHandler::with_options(
        "fixture".into(),
        std::sync::Arc::new(anytls_padding::PaddingFactory::new(b"stop=1\n0=0-0").unwrap()),
        false,
        anytls_client_pool::PoolOptions {
            disable_reuse,
            ..Default::default()
        },
    )
    .with_client_metadata(metadata.into())
}

use crate::{
    address::{Address, NetLocation},
    transport::async_stream::AsyncStream,
    transport::tcp::{
        carrier_dialer::{CarrierDialer, RouteKey},
        tcp_handler::{ClientTransport, TcpClientHandler},
    },
};
use std::{
    io,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[derive(Debug)]
struct Route(RouteKey);
#[async_trait::async_trait]
impl CarrierDialer for Route {
    async fn open_stream(&self) -> io::Result<Box<dyn AsyncStream>> {
        unreachable!("the test supplies its own carrier stream")
    }
    fn route_key(&self) -> &RouteKey {
        &self.0
    }
}

// Parse the protocol independently of its production FrameCodec.
async fn peer(mut io: tokio::io::DuplexStream, metadata: String) {
    let mut auth = [0; 34];
    io.read_exact(&mut auth).await.unwrap();
    assert_eq!(&auth[32..], &[0, 0]);
    let mut first = true;
    loop {
        let mut header = [0; 7];
        if io.read_exact(&mut header).await.is_err() {
            return;
        }
        let length = u16::from_be_bytes([header[5], header[6]]) as usize;
        let mut payload = vec![0; length];
        io.read_exact(&mut payload).await.unwrap();
        if first {
            assert_eq!(header[0], 4);
            let settings = std::str::from_utf8(&payload).unwrap();
            let client = settings
                .lines()
                .find_map(|line| line.strip_prefix("client="))
                .unwrap();
            assert_eq!(client, metadata);
            first = false;
        } else if header[0] == 2 {
            // The first PSH on each stream contains its destination.
            assert_eq!(payload[0], 3);
            let mut response = vec![2];
            response.extend_from_slice(&header[1..5]);
            response.extend_from_slice(&[0, 1, b'R']);
            io.write_all(&response).await.unwrap();
        }
    }
}

#[tokio::test]
async fn metadata_reaches_the_wire_and_disabled_reuse_redials() {
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        for disable in [false, true] {
            for metadata in [String::new(), "AeroBox/测试=1".into(), "x".repeat(65_479)] {
                let handler = anytls_handler(&metadata, disable).unwrap();
                let route = Arc::new(Route(RouteKey(vec![1])));
                let calls = Arc::new(AtomicUsize::new(0));
                let tasks = Arc::new(parking_lot::Mutex::new(Vec::new()));
                for _ in 0..2 {
                    let calls = calls.clone();
                    let tasks = tasks.clone();
                    let metadata = metadata.clone();
                    let transport = ClientTransport {
                        reopen: None,
                        route: route.clone(),
                        open: Box::pin(async move {
                            calls.fetch_add(1, Ordering::SeqCst);
                            let (client, server) = tokio::io::duplex(4096);
                            tasks.lock().push(tokio::spawn(peer(server, metadata)));
                            Ok(Box::new(client) as Box<dyn AsyncStream>)
                        }),
                    };
                    let mut stream = handler
                        .connect_client_tcp(
                            transport,
                            NetLocation::new(Address::Hostname("target.test".into()), 443).into(),
                        )
                        .await
                        .unwrap()
                        .client_stream;
                    assert_eq!(stream.read_u8().await.unwrap(), b'R');
                    stream.shutdown().await.unwrap();
                    drop(stream);
                    for _ in 0..10 {
                        tokio::task::yield_now().await;
                    }
                }
                assert_eq!(calls.load(Ordering::SeqCst), if disable { 2 } else { 1 });
                drop(handler);
                let handles = std::mem::take(&mut *tasks.lock());
                for handle in handles {
                    handle.await.unwrap();
                }
            }
        }
    })
    .await
    .unwrap();
}

#[test]
fn metadata_rejects_frame_overflow_and_settings_injection() {
    for metadata in [
        "a\nkey=value".into(),
        "a\rb".into(),
        "x".repeat(65_480),
        "界".repeat(21_827),
    ] {
        let error = anytls_handler(&metadata, false).err().unwrap();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
    }
}
