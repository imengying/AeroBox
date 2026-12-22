//! Exercise Android's production obfuscation sockets without the TLS engine.
#![allow(dead_code)]

#[path = "../../../../../crates/shoes/src/config/types/quic_client.rs"]
mod quic_options;
mod common {
    pub fn default_true() -> bool {
        true
    }
}
mod config {
    pub(crate) use crate::quic_options as quic_client;
}
#[path = "../../../../../crates/shoes/src/quic_client/gecko.rs"]
mod gecko;
#[path = "../../../../../crates/shoes/src/quic_client/hop.rs"]
mod hop;
#[path = "../../../../../crates/shoes/src/network_tasks.rs"]
mod network_tasks;
#[path = "../../../../../crates/shoes/src/quic_client/obfs.rs"]
mod obfs;
#[path = "../../../../../crates/shoes/src/quic_client/salamander.rs"]
mod salamander;

use quic_options::{HoppingConfig, Obfuscation, Secret};
use quinn::{
    AsyncUdpSocket, Runtime,
    udp::{RecvMeta, Transmit},
};
use std::{future::poll_fn, io::IoSliceMut, net::SocketAddr, sync::Arc, time::Duration};

const PASSWORD: &str = "gecko-loopback-password";

fn socket() -> Arc<dyn AsyncUdpSocket> {
    quinn::TokioRuntime
        .wrap_udp_socket(std::net::UdpSocket::bind("127.0.0.1:0").unwrap())
        .unwrap()
}

async fn send(socket: &Arc<dyn AsyncUdpSocket>, destination: SocketAddr, bytes: &[u8]) {
    let mut poller = socket.clone().create_io_poller();
    loop {
        match socket.try_send(&Transmit {
            destination,
            contents: bytes,
            ecn: None,
            segment_size: None,
            src_ip: None,
        }) {
            Ok(()) => return,
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                poll_fn(|cx| poller.as_mut().poll_writable(cx))
                    .await
                    .unwrap();
            }
            Err(error) => panic!("socket send failed: {error}"),
        }
    }
}

async fn recv(socket: &Arc<dyn AsyncUdpSocket>) -> (SocketAddr, Vec<u8>) {
    let mut bytes = vec![0; 65_536];
    let mut meta = [RecvMeta::default()];
    let count = poll_fn(|cx| socket.poll_recv(cx, &mut [IoSliceMut::new(&mut bytes)], &mut meta))
        .await
        .unwrap();
    assert_eq!(count, 1);
    bytes.truncate(meta[0].len);
    assert_eq!(meta[0].stride, bytes.len());
    (meta[0].addr, bytes)
}

#[tokio::test]
async fn actual_udp_socket_preserves_mtu_and_reassembles_reversed_wire_fragments() {
    tokio::time::timeout(Duration::from_secs(5), async {
        for gecko in [false, true] {
            let options = if gecko {
                Obfuscation::Gecko {
                    password: Secret(PASSWORD.into()),
                    min_packet_size: 2048,
                    max_packet_size: 2048,
                }
            } else {
                Obfuscation::Salamander {
                    password: Secret(PASSWORD.into()),
                }
            };
            let client = obfs::wrap(socket(), Some(&options)).unwrap();
            let peer = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let destination = peer.local_addr().unwrap();
            let short = vec![0x41; obfs::MAX_QUIC_MTU as usize];
            send(&client, destination, &short).await;
            let mut wire = vec![0; 65_536];
            let (length, address) = peer.recv_from(&mut wire).await.unwrap();
            assert_eq!(
                length, 1452,
                "the discovered QUIC MTU must leave room for obfuscation"
            );
            peer.send_to(&wire[..length], address).await.unwrap();
            assert_eq!(recv(&client).await, (destination, short));

            let long = vec![0xc0; 1200];
            send(&client, destination, &long).await;
            let mut frames = Vec::new();
            let mut count = 1;
            while frames.len() < count {
                let (length, source) = peer.recv_from(&mut wire).await.unwrap();
                assert_eq!(source, address);
                frames.push(wire[..length].to_vec());
                if gecko {
                    assert_eq!(length, 2048);
                    salamander::decode(PASSWORD, &mut wire[..length]).unwrap();
                    assert_eq!(wire[0], 0x80);
                    count = (wire[2] & 15) as usize;
                    assert!((2..=8).contains(&count));
                }
            }
            for frame in frames.iter().rev() {
                peer.send_to(frame, address).await.unwrap();
            }
            assert_eq!(recv(&client).await, (destination, long));
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn hopping_uses_gecko_for_each_new_socket_and_keeps_pending_previous_replies() {
    tokio::time::timeout(Duration::from_secs(30), async {
        let lifetime = network_tasks::NetworkLifetime::default();
        let sockets = Arc::new(parking_lot::Mutex::new(Vec::new()));
        let options = Obfuscation::Gecko {
            password: Secret(PASSWORD.into()),
            min_packet_size: 0,
            max_packet_size: 0,
        };
        let peer = obfs::wrap(socket(), Some(&options)).unwrap();
        let destination = peer.local_addr().unwrap();
        let factory: hop::SocketFactory = {
            let sockets = sockets.clone();
            Arc::new(move || {
                let physical = socket();
                sockets.lock().push(Arc::downgrade(&physical));
                obfs::wrap(physical, Some(&options))
            })
        };
        let client: Arc<dyn AsyncUdpSocket> = lifetime
            .scope(async {
                hop::HoppingSocket::new(
                    factory,
                    destination,
                    &HoppingConfig {
                        ports: destination.port().to_string(),
                        interval_secs: Some(5),
                        min_interval_secs: None,
                        max_interval_secs: None,
                    },
                )
                .unwrap()
            })
            .await;
        let mut last_source = None;
        for sequence in 0..3 {
            let mut payload = vec![sequence; 1200];
            payload[0] = 0xc0;
            send(&client, destination, &payload).await;
            let (source, received) = recv(&peer).await;
            assert_eq!(received, payload);
            assert_ne!(last_source, Some(source));
            last_source = Some(source);
            // Register the timer before advancing, without sleeping five seconds.
            tokio::task::yield_now().await;
            tokio::time::pause();
            tokio::time::advance(Duration::from_secs(6)).await;
            tokio::task::yield_now().await;
            tokio::time::resume();
            send(&peer, source, &payload).await;
            assert_eq!(recv(&client).await, (destination, payload));
            assert_eq!(
                sockets
                    .lock()
                    .iter()
                    .filter(|socket| socket.strong_count() > 0)
                    .count(),
                2
            );
        }
        drop(client);
        lifetime.cancel();
        lifetime.wait().await;
        assert!(
            sockets
                .lock()
                .iter()
                .all(|socket| socket.strong_count() == 0)
        );
    })
    .await
    .unwrap();
}

#[test]
fn native_gecko_defaults_and_invalid_ranges_are_checked() {
    for (min, max, valid) in [
        (0, 0, true),
        (1, 1, true),
        (2048, 2048, true),
        (0, 511, false),
        (1201, 0, false),
        (1, 2049, false),
    ] {
        let options = Obfuscation::Gecko {
            password: Secret(PASSWORD.into()),
            min_packet_size: min,
            max_packet_size: max,
        };
        assert_eq!(options.validate().is_ok(), valid);
        if min == 0 && max == 0 {
            assert_eq!(options.gecko_packet_sizes(), Some((512, 1200)));
        }
    }
}
