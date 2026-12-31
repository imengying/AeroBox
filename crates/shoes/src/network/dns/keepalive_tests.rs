use std::{sync::Arc, time::Duration};

use hickory_resolver::proto::{
    op::{Message, Query},
    rr::{
        Name, RData, Record, RecordType,
        rdata::{
            A,
            opt::{EdnsCode, EdnsOption},
        },
    },
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio_util::task::AbortOnDropHandle;

use super::hickory_resolver::{HickoryResolver, HickoryResolverOptions};
use crate::network::resolver::{NativeResolver, Resolver};

trait Stream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Stream for T {}

async fn closed(stream: &mut dyn Stream, tls: bool) {
    let result = tokio::time::timeout(Duration::from_millis(500), stream.read(&mut [0]))
        .await
        .expect("retired DNS socket stayed open");
    // The transport owner closes its socket directly when retiring an idle
    // exchange. rustls reports that EOF without close_notify as UnexpectedEof.
    assert!(
        matches!(result, Ok(0))
            || tls
                && result
                    .as_ref()
                    .is_err_and(|error| error.kind() == std::io::ErrorKind::UnexpectedEof),
        "unexpected DNS data while retiring connection: {result:?}"
    );
}

async fn read(stream: &mut dyn Stream) -> Message {
    let len = stream.read_u16().await.unwrap();
    let mut bytes = vec![0; usize::from(len)];
    stream.read_exact(&mut bytes).await.unwrap();
    let message = Message::from_vec(&bytes).unwrap();
    assert_eq!(
        message
            .edns
            .as_ref()
            .unwrap()
            .options()
            .get_all(EdnsCode::Keepalive),
        vec![&EdnsOption::Unknown(11, vec![])]
    );
    message
}

async fn reply(stream: &mut dyn Stream, query: Message, keepalive: Vec<Vec<u8>>) {
    let mut message = query.clone().into_response();
    message.add_answer(Record::from_rdata(
        query.queries[0].name().clone(),
        0,
        RData::A(A::new(192, 0, 2, 1)),
    ));
    message
        .edns
        .get_or_insert_with(Default::default)
        .options_mut()
        .remove(EdnsCode::Keepalive);
    for value in keepalive {
        message
            .edns
            .get_or_insert_with(Default::default)
            .options_mut()
            .insert(EdnsOption::Unknown(11, value));
    }
    let bytes = message.to_vec().unwrap();
    stream.write_u16(bytes.len() as u16).await.unwrap();
    stream.write_all(&bytes).await.unwrap();
    stream.flush().await.unwrap();
}

fn query(index: usize) -> Vec<u8> {
    let mut message = Message::query();
    message.add_query(Query::query(
        Name::from_ascii(format!("query{index}.example.")).unwrap(),
        RecordType::A,
    ));
    // Downstream connection state must be replaced, not forwarded upstream.
    message
        .edns
        .get_or_insert_with(Default::default)
        .options_mut()
        .insert(EdnsOption::Unknown(11, vec![0xff, 0xff]));
    message.to_vec().unwrap()
}

async fn exchange(resolver: &HickoryResolver, index: usize) {
    let response = Message::from_vec(&resolver.exchange(query(index)).await.unwrap()).unwrap();
    assert_eq!(response.answers.len(), 1);
    assert!(
        response
            .edns
            .as_ref()
            .is_none_or(|edns| edns.options().get(EdnsCode::Keepalive).is_none())
    );
}

#[tokio::test]
async fn tcp_and_dot_idle_deadlines_zero_drainage_and_missing_options() {
    tokio::time::timeout(Duration::from_secs(20), async {
        for tls in [false, true] {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
            let mut roots = rustls::RootCertStore::empty();
            roots.add(cert.cert.der().clone()).unwrap();
            let server =
                rustls::ServerConfig::builder_with_provider(aerobox_crypto::shared_provider())
                    .with_safe_default_protocol_versions()
                    .unwrap()
                    .with_no_client_auth()
                    .with_single_cert(
                        vec![cert.cert.der().clone()],
                        rustls::pki_types::PrivatePkcs8KeyDer::from(
                            cert.signing_key.serialize_der(),
                        )
                        .into(),
                    )
                    .unwrap();
            let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server));
            let (events, mut received) = tokio::sync::mpsc::unbounded_channel();
            let (release, released) = tokio::sync::oneshot::channel();
            let peer = AbortOnDropHandle::new(tokio::spawn(async move {
                let accept = || async {
                    let (socket, _) = listener.accept().await.unwrap();
                    if tls {
                        Box::new(acceptor.accept(socket).await.unwrap()) as Box<dyn Stream>
                    } else {
                        Box::new(socket) as Box<dyn Stream>
                    }
                };
                let mut stream = accept().await;
                let first = read(stream.as_mut()).await;
                reply(stream.as_mut(), first, vec![1u16.to_be_bytes().to_vec()]).await;
                closed(stream.as_mut(), tls).await;
                events.send("idle").unwrap();
                let mut stream = accept().await;
                let first = read(stream.as_mut()).await;
                let second = read(stream.as_mut()).await;
                reply(stream.as_mut(), first, vec![vec![0, 0]]).await;
                events.send("draining").unwrap();
                // A fresh request must use a new connection while the old
                // connection still owes its second, delayed response.
                let mut next = accept().await;
                let fresh = read(next.as_mut()).await;
                reply(next.as_mut(), fresh, vec![10u16.to_be_bytes().to_vec()]).await;
                released.await.unwrap();
                reply(stream.as_mut(), second, vec![]).await;
                closed(stream.as_mut(), tls).await;
                // Absent or malformed options withdraw the preceding offer.
                for option in [vec![], vec![vec![1]], vec![vec![0, 1], vec![0, 1]]] {
                    let request = read(next.as_mut()).await;
                    reply(next.as_mut(), request, vec![10u16.to_be_bytes().to_vec()]).await;
                    let request = read(next.as_mut()).await;
                    reply(next.as_mut(), request, option).await;
                    tokio::time::sleep(Duration::from_millis(1050)).await;
                    events.send("reuse").unwrap();
                    let request = read(next.as_mut()).await;
                    reply(next.as_mut(), request, vec![]).await;
                }
                let request = read(next.as_mut()).await;
                reply(next.as_mut(), request, vec![1u16.to_be_bytes().to_vec()]).await;
                let _cancelled = read(next.as_mut()).await;
                assert!(
                    tokio::time::timeout(Duration::from_millis(160), next.read(&mut [0]))
                        .await
                        .is_err(),
                    "idle timeout interrupted an outstanding DNS response"
                );
                events.send("cancel").unwrap();
                closed(next.as_mut(), tls).await;
            }));
            let bootstrap: Arc<dyn Resolver> = Arc::new(NativeResolver::new());
            let chain = Arc::new(
                crate::transport::tcp::chain_builder::build_direct_chain_group(bootstrap.clone()),
            );
            let options = HickoryResolverOptions {
                request_timeout: Some(Duration::from_secs(2)),
                attempts: 1,
                ..Default::default()
            };
            let resolver = Arc::new(
                crate::transport::rustls_config_util::with_test_roots(roots, || {
                    if tls {
                        HickoryResolver::tls(address, "localhost".into(), chain, bootstrap, options)
                    } else {
                        HickoryResolver::tcp(address, chain, bootstrap, options)
                    }
                })
                .unwrap(),
            );
            exchange(&resolver, 0).await;
            assert_eq!(received.recv().await, Some("idle"));
            let mut pending = tokio::task::JoinSet::new();
            for index in [1, 2] {
                let resolver = resolver.clone();
                pending.spawn(async move { exchange(&resolver, index).await });
            }
            assert_eq!(received.recv().await, Some("draining"));
            // Writing the zero offer on the peer does not mean the client has
            // consumed it yet. Wait for that response before requiring a new
            // connection; the second query must still be pending on the old one.
            pending.join_next().await.unwrap().unwrap();
            exchange(&resolver, 3).await;
            release.send(()).unwrap();
            pending.join_next().await.unwrap().unwrap();
            for index in [4, 7, 10] {
                exchange(&resolver, index).await;
                exchange(&resolver, index + 1).await;
                assert_eq!(received.recv().await, Some("reuse"));
                exchange(&resolver, index + 2).await;
            }
            exchange(&resolver, 13).await;
            let cancel = {
                let resolver = resolver.clone();
                tokio::spawn(async move { exchange(&resolver, 14).await })
            };
            assert_eq!(received.recv().await, Some("cancel"));
            cancel.abort();
            assert!(cancel.await.unwrap_err().is_cancelled());
            peer.await.unwrap();
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn udp_never_sends_or_propagates_connection_keepalive() {
    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let address = socket.local_addr().unwrap();
    let peer = AbortOnDropHandle::new(tokio::spawn(async move {
        let mut bytes = [0; 2048];
        let (length, source) = socket.recv_from(&mut bytes).await.unwrap();
        let request = Message::from_vec(&bytes[..length]).unwrap();
        assert!(
            request
                .edns
                .as_ref()
                .unwrap()
                .options()
                .get(EdnsCode::Keepalive)
                .is_none()
        );
        let mut response = request.into_response();
        response
            .edns
            .get_or_insert_with(Default::default)
            .options_mut()
            .insert(EdnsOption::Unknown(11, vec![0, 0]));
        socket
            .send_to(&response.to_vec().unwrap(), source)
            .await
            .unwrap();
    }));
    let bootstrap: Arc<dyn Resolver> = Arc::new(NativeResolver::new());
    let chain =
        Arc::new(crate::transport::tcp::chain_builder::build_direct_chain_group(bootstrap.clone()));
    let resolver =
        HickoryResolver::udp(address, chain, bootstrap, HickoryResolverOptions::default()).unwrap();
    let answer = Message::from_vec(&resolver.exchange(query(0)).await.unwrap()).unwrap();
    assert!(
        answer
            .edns
            .as_ref()
            .unwrap()
            .options()
            .get(EdnsCode::Keepalive)
            .is_none()
    );
    peer.await.unwrap();
}
