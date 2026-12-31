use super::*;
use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

#[derive(Default)]
struct WriteLog {
    writes: Vec<Vec<u8>>,
    pending: Vec<u8>,
    flushed: Vec<Vec<u8>>,
}

struct RecordingWriter(Arc<Mutex<WriteLog>>);

impl tokio::io::AsyncWrite for RecordingWriter {
    fn poll_write(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let mut log = self.0.lock();
        log.writes.push(data.to_vec());
        log.pending.extend_from_slice(data);
        Poll::Ready(Ok(data.len()))
    }
    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut log = self.0.lock();
        let bytes = std::mem::take(&mut log.pending);
        log.flushed.push(bytes);
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.poll_flush(cx)
    }
}

fn writer_state() -> (Arc<ClientSessionState>, mpsc::Receiver<OutgoingMessage>) {
    let (outgoing_tx, rx) = mpsc::channel(STREAM_CHANNEL_BUFFER);
    let state = Arc::new(ClientSessionState {
        streams: Mutex::new(HashMap::new()),
        stream_id_counter: AtomicU32::new(1),
        outgoing_tx,
        is_closed: Arc::new(AtomicBool::new(false)),
        padding: Arc::new(parking_lot::RwLock::new(Arc::new(
            PaddingFactory::new(b"stop=1\n0=0-0").unwrap(),
        ))),
        peer_version: AtomicU8::new(1),
        open_deadline: Mutex::new(None),
        deadline_changed: Notify::new(),
        send_padding: AtomicBool::new(false),
        pkt_counter: AtomicU32::new(0),
        initial_buffer: std::sync::Mutex::new(None),
        close_notify: CancellationToken::new(),
    });
    (state, rx)
}

fn warm_session() -> (Arc<AnyTlsClientSession>, mpsc::Receiver<OutgoingMessage>) {
    let (state, rx) = writer_state();
    let session = Arc::new(AnyTlsClientSession {
        state,
        tasks: Vec::new(),
    });
    (session, rx)
}

#[tokio::test]
async fn closed_stream_open_is_retryable_without_registering_or_queueing() {
    let (session, mut rx) = warm_session();
    session.close();
    let destination = NetLocation::from_str("example.org:443", None).unwrap();
    assert!(
        session
            .try_open_stream(destination.clone())
            .await
            .unwrap()
            .is_none()
    );
    assert!(session.state.streams.lock().is_empty());
    assert!(matches!(
        rx.try_recv(),
        Err(mpsc::error::TryRecvError::Empty)
    ));
    let error = session.open_stream(destination).await.err().unwrap();
    assert_eq!(error.kind(), io::ErrorKind::NotConnected);
}

#[tokio::test]
async fn queued_syn_is_the_stream_open_retry_boundary() {
    for queued_syn in [false, true] {
        let (session, mut rx) = warm_session();
        let backlog = if queued_syn {
            STREAM_CHANNEL_BUFFER - 1
        } else {
            STREAM_CHANNEL_BUFFER
        };
        for _ in 0..backlog {
            session
                .state
                .outgoing_tx
                .try_send(OutgoingMessage::Fin { stream_id: 1 })
                .unwrap();
        }
        let destination = NetLocation::from_str("example.org:443", None).unwrap();
        let mut opening = Box::pin(session.try_open_stream(destination));
        assert!(futures::poll!(&mut opening).is_pending());
        rx.close();
        for _ in 0..backlog {
            assert!(matches!(
                rx.try_recv().unwrap(),
                OutgoingMessage::Fin { stream_id: 1 }
            ));
        }
        if queued_syn {
            assert!(matches!(
                rx.try_recv().unwrap(),
                OutgoingMessage::Control {
                    cmd: Command::Syn,
                    stream_id: 2,
                    ..
                }
            ));
        }
        assert!(rx.is_empty());
        drop(rx);
        let result = opening.await;
        if queued_syn {
            assert_eq!(result.err().unwrap().kind(), io::ErrorKind::BrokenPipe);
        } else {
            assert!(result.unwrap().is_none());
        }
        assert!(!session.is_reusable());
        assert!(session.state.streams.lock().is_empty());
    }
}

#[tokio::test]
async fn session_closure_while_reserving_syn_does_not_admit_it() {
    let (session, mut rx) = warm_session();
    for _ in 0..STREAM_CHANNEL_BUFFER {
        session
            .state
            .outgoing_tx
            .try_send(OutgoingMessage::Fin { stream_id: 1 })
            .unwrap();
    }
    let destination = NetLocation::from_str("example.org:443", None).unwrap();
    let mut opening = Box::pin(session.try_open_stream(destination));
    assert!(futures::poll!(&mut opening).is_pending());
    session.close();
    assert!(matches!(
        rx.try_recv().unwrap(),
        OutgoingMessage::Fin { stream_id: 1 }
    ));
    assert!(matches!(
        futures::poll!(&mut opening),
        Poll::Ready(Ok(None))
    ));
    for _ in 1..STREAM_CHANNEL_BUFFER {
        assert!(matches!(
            rx.try_recv().unwrap(),
            OutgoingMessage::Fin { stream_id: 1 }
        ));
    }
    assert!(matches!(
        rx.try_recv(),
        Err(mpsc::error::TryRecvError::Empty)
    ));
    assert!(session.state.streams.lock().is_empty());
}

#[tokio::test]
async fn padding_segments_preserve_write_boundaries_without_flushing() {
    for case in crate::protocol::anytls::anytls_padding::padding_write_cases() {
        let (state, _rx) = writer_state();
        *state.padding.write() =
            Arc::new(PaddingFactory::new(format!("stop=8\n1={}", case.sizes).as_bytes()).unwrap());
        state.send_padding.store(true, Ordering::Relaxed);
        let log = Arc::new(Mutex::new(WriteLog::default()));
        ClientSessionState::write_with_padding(
            &state,
            &mut RecordingWriter(log.clone()),
            &case.payload,
            &mut BytesMut::new(),
        )
        .await
        .unwrap();
        let log = log.lock();
        assert_eq!(log.writes, case.writes, "sizes={}", case.sizes);
        assert!(log.flushed.is_empty());
        assert_eq!(state.pkt_counter.load(Ordering::Relaxed), 1);
    }
}

#[tokio::test]
async fn padding_updates_propagate_without_resetting_sessions() {
    use tokio::io::AsyncReadExt;
    let (state, _rx) = writer_state();
    let (unrelated, _other_rx) = writer_state();
    state.send_padding.store(true, Ordering::Relaxed);
    state.pkt_counter.store(4, Ordering::Relaxed);
    let scheme = b"stop=10\n0=9-9\n5=1048576-1048576\n6=128-128";
    state
        .handle_frame(Frame::with_data(
            Command::UpdatePaddingScheme,
            0,
            Bytes::from_static(scheme),
        ))
        .await
        .unwrap();
    let expected = PaddingFactory::new(scheme).unwrap();
    assert_eq!(state.padding.read().md5(), expected.md5());
    assert_ne!(unrelated.padding.read().md5(), expected.md5());
    assert_eq!(state.pkt_counter.load(Ordering::Relaxed), 4);
    state
        .handle_frame(Frame::with_data(
            Command::UpdatePaddingScheme,
            0,
            Bytes::from_static(b"stop=invalid"),
        ))
        .await
        .unwrap();
    assert_eq!(state.padding.read().md5(), expected.md5());

    let log = Arc::new(Mutex::new(WriteLog::default()));
    let mut writer = RecordingWriter(log.clone());
    let payload = Frame::data(1, Bytes::from_static(b"payload")).encode();
    ClientSessionState::write_with_padding(&state, &mut writer, &payload, &mut BytesMut::new())
        .await
        .unwrap();
    let mut wire = BytesMut::from(log.lock().pending.as_slice());
    assert_eq!(wire.len(), 1 << 20);
    assert_eq!(
        FrameCodec::decode(&mut wire).unwrap().unwrap().data,
        b"payload"[..]
    );
    let mut frames = 0;
    while let Some(frame) = FrameCodec::decode(&mut wire).unwrap() {
        assert_eq!(frame.cmd, Command::Waste);
        frames += 1;
    }
    assert!(wire.is_empty());
    assert!(frames > 1);

    let (transport, mut peer) = tokio::io::duplex(1024);
    let session = AnyTlsClientSession::new(Box::new(transport), "test", state.padding.clone())
        .await
        .unwrap();
    let mut auth = [0; 43];
    peer.read_exact(&mut auth).await.unwrap();
    assert_eq!(&auth[32..34], &[0, 9]);
    let mut settings = session
        .state
        .initial_buffer
        .lock()
        .unwrap()
        .clone()
        .unwrap();
    let settings = FrameCodec::decode(&mut settings).unwrap().unwrap();
    assert_eq!(
        StringMap::from_bytes(&settings.data)
            .get("padding-md5")
            .unwrap(),
        expected.md5()
    );
    drop(session);

    state.send_padding.store(false, Ordering::Relaxed);
    state
        .handle_frame(Frame::with_data(
            Command::UpdatePaddingScheme,
            0,
            Bytes::from_static(b"stop=100\n6=256-256"),
        ))
        .await
        .unwrap();
    log.lock().pending.clear();
    ClientSessionState::write_with_padding(&state, &mut writer, &payload, &mut BytesMut::new())
        .await
        .unwrap();
    assert_eq!(log.lock().pending, payload);
    assert_eq!(state.pkt_counter.load(Ordering::Relaxed), 5);
}

#[tokio::test]
async fn authentication_padding_length_matches_its_clamped_body() {
    use tokio::io::AsyncReadExt;
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        let (transport, mut peer) = tokio::io::duplex(31);
        let task = tokio::spawn(async move {
            let mut transport: Box<dyn AsyncStream> = Box::new(transport);
            let padding = PaddingFactory::new(b"stop=8\n0=1048576-1048576").unwrap();
            ClientSessionState::send_auth(&mut transport, &[42; 32], &padding)
                .await
                .unwrap();
        });
        let mut bytes = Vec::new();
        peer.read_to_end(&mut bytes).await.unwrap();
        task.await.unwrap();
        assert_eq!(&bytes[..32], &[42; 32]);
        assert_eq!(&bytes[32..34], &[255, 255]);
        assert_eq!(bytes.len(), 34 + 65535);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn split_waste_respects_payload_record_wire_budget() {
    let payload = Frame::data(1, Bytes::from_static(b"payload")).encode();
    let frame_limit = u16::MAX as usize + FRAME_HEADER_SIZE;
    for budget in [
        8,
        frame_limit,
        frame_limit + 7,
        frame_limit + 8,
        70000,
        (1 << 20) - payload.len(),
    ] {
        let size = payload.len() + budget;
        let (state, _rx) = writer_state();
        *state.padding.write() =
            Arc::new(PaddingFactory::new(format!("stop=2\n1={size}-{size}").as_bytes()).unwrap());
        state.send_padding.store(true, Ordering::Relaxed);
        let log = Arc::new(Mutex::new(WriteLog::default()));
        ClientSessionState::write_with_padding(
            &state,
            &mut RecordingWriter(log.clone()),
            &payload,
            &mut BytesMut::new(),
        )
        .await
        .unwrap();
        let mut bytes = BytesMut::from(log.lock().pending.as_slice());
        let remainder = budget % frame_limit;
        let unused = if remainder <= FRAME_HEADER_SIZE {
            remainder
        } else {
            0
        };
        assert_eq!(bytes.len(), size - unused, "budget={budget}");
        assert_eq!(
            FrameCodec::decode(&mut bytes).unwrap().unwrap().cmd,
            Command::Psh
        );
        while !bytes.is_empty() {
            let waste = FrameCodec::decode(&mut bytes)
                .unwrap()
                .expect("complete WASTE frame");
            assert_eq!(waste.cmd, Command::Waste);
            assert!(waste.data.iter().all(|byte| *byte == 0));
        }
    }
}

#[tokio::test]
async fn watchdog_arms_only_for_version_two_warm_syns() {
    for (version, id, command, armed) in [
        (1, 2, Command::Syn, false),
        (2, 1, Command::Syn, false),
        (2, 2, Command::Syn, true),
        (2, 2, Command::HeartRequest, false),
    ] {
        let (state, rx) = writer_state();
        state.peer_version.store(version, Ordering::Relaxed);
        state
            .outgoing_tx
            .try_send(OutgoingMessage::Control {
                cmd: command,
                stream_id: id,
                data: Bytes::new(),
            })
            .unwrap();
        let log = Arc::new(Mutex::new(WriteLog::default()));
        let mut writer = Box::pin(ClientSessionState::writer_loop(
            Arc::downgrade(&state),
            RecordingWriter(log.clone()),
            rx,
            state.close_notify.clone(),
        ));
        assert!(
            writer
                .as_mut()
                .poll(&mut Context::from_waker(std::task::Waker::noop()))
                .is_pending()
        );
        assert_eq!(log.lock().flushed.len(), 1);
        assert_eq!(
            state.open_deadline.lock().is_some(),
            armed,
            "v{version} stream {id} {command:?}"
        );
    }
}

#[tokio::test]
async fn pure_padding_splits_at_the_frame_payload_limit() {
    let payload = Frame::data(1, Bytes::from_static(b"payload")).encode();
    let size = payload.len();
    let (state, _rx) = writer_state();
    *state.padding.write() = Arc::new(
        PaddingFactory::new(format!("stop=2\n1={size}-{size},70000-70000").as_bytes()).unwrap(),
    );
    state.send_padding.store(true, Ordering::Relaxed);
    let log = Arc::new(Mutex::new(WriteLog::default()));
    ClientSessionState::write_with_padding(
        &state,
        &mut RecordingWriter(log.clone()),
        &payload,
        &mut BytesMut::new(),
    )
    .await
    .unwrap();
    let mut bytes = BytesMut::from(log.lock().pending.as_slice());
    assert_eq!(bytes.len(), payload.len() + 70000 + 2 * FRAME_HEADER_SIZE);
    let data = FrameCodec::decode(&mut bytes).unwrap().unwrap();
    assert_eq!(
        (data.cmd, data.data.as_ref()),
        (Command::Psh, &b"payload"[..])
    );
    for size in [65535, 4465] {
        let waste = FrameCodec::decode(&mut bytes).unwrap().unwrap();
        assert_eq!((waste.cmd, waste.stream_id), (Command::Waste, 0));
        assert_eq!(waste.data.len(), size);
        assert!(waste.data.iter().all(|byte| *byte == 0));
    }
    assert!(bytes.is_empty());
}

#[tokio::test]
async fn authentication_padding_is_clamped_to_its_wire_length() {
    tokio::time::timeout(Duration::from_secs(2), async {
        let (io, mut peer) = tokio::io::duplex(4096);
        let mut transport: Box<dyn AsyncStream> = Box::new(io);
        let padding = PaddingFactory::new(b"stop=2\n0=1048576-1048576").unwrap();
        let sending = async {
            ClientSessionState::send_auth(&mut transport, &[42; 32], &padding)
                .await
                .unwrap();
            transport.shutdown().await.unwrap();
        };
        let receiving = async {
            let mut auth = Vec::new();
            peer.read_to_end(&mut auth).await.unwrap();
            assert_eq!(&auth[..32], &[42; 32]);
            let length = u16::from_be_bytes([auth[32], auth[33]]);
            assert_eq!(length, u16::MAX);
            assert_eq!(auth.len(), 34 + usize::from(length));
            assert!(auth[34..].iter().all(|byte| *byte == 0));
        };
        tokio::join!(sending, receiving);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn writer_batches_ready_data_but_preserves_flush_and_fin_barriers() {
    for (count, size, expected_flushes) in [(3, 64, 2), (5, 65535, 3)] {
        let (state, rx) = writer_state();
        for i in 0..count {
            state
                .outgoing_tx
                .try_send(OutgoingMessage::Data {
                    stream_id: 1,
                    data: Bytes::from(vec![i as u8; size]),
                })
                .unwrap();
        }
        let (done, mut barrier) = oneshot::channel();
        state
            .outgoing_tx
            .try_send(OutgoingMessage::Flush { done })
            .unwrap();
        state
            .outgoing_tx
            .try_send(OutgoingMessage::Fin { stream_id: 1 })
            .unwrap();
        let log = Arc::new(Mutex::new(WriteLog::default()));
        let mut writer = Box::pin(ClientSessionState::writer_loop(
            Arc::downgrade(&state),
            RecordingWriter(log.clone()),
            rx,
            state.close_notify.clone(),
        ));
        // A quota can yield before the barrier; repeated polls must eventually reach it.
        let mut acknowledged = false;
        for _ in 0..4 {
            assert!(
                writer
                    .as_mut()
                    .poll(&mut Context::from_waker(futures::task::noop_waker_ref()))
                    .is_pending()
            );
            if barrier.try_recv().is_ok() {
                acknowledged = true;
                break;
            }
        }
        assert!(acknowledged, "flush barrier was not acknowledged");
        let log = log.lock();
        assert!(log.pending.is_empty());
        assert_eq!(log.flushed.len(), expected_flushes);
        let mut bytes = BytesMut::from(log.flushed.concat().as_slice());
        for i in 0..count {
            let frame = FrameCodec::decode(&mut bytes).unwrap().unwrap();
            assert_eq!(frame.cmd, Command::Psh);
            assert_eq!(frame.data.as_ref(), vec![i as u8; size]);
        }
        assert_eq!(
            FrameCodec::decode(&mut bytes).unwrap().unwrap().cmd,
            Command::Fin
        );
        assert!(bytes.is_empty());
    }
}

#[tokio::test]
async fn writer_flushes_sparse_data_without_an_explicit_barrier() {
    let (state, rx) = writer_state();
    state
        .outgoing_tx
        .try_send(OutgoingMessage::Data {
            stream_id: 1,
            data: Bytes::from_static(b"request"),
        })
        .unwrap();
    let log = Arc::new(Mutex::new(WriteLog::default()));
    let mut writer = Box::pin(ClientSessionState::writer_loop(
        Arc::downgrade(&state),
        RecordingWriter(log.clone()),
        rx,
        state.close_notify.clone(),
    ));
    assert!(
        writer
            .as_mut()
            .poll(&mut Context::from_waker(futures::task::noop_waker_ref()))
            .is_pending()
    );
    assert!(log.lock().pending.is_empty());
    assert_eq!(log.lock().flushed.len(), 1);
}

#[tokio::test]
async fn padding_transition_preserves_data_under_transport_backpressure() {
    use tokio::io::AsyncReadExt;

    tokio::time::timeout(Duration::from_secs(5), async {
        let (state, rx) = writer_state();
        *state.padding.write() =
            Arc::new(PaddingFactory::new(b"stop=3\n0=0-0\n1=128-128\n2=128-128").unwrap());
        state.send_padding.store(true, Ordering::Relaxed);
        for index in 0..5 {
            state
                .outgoing_tx
                .try_send(OutgoingMessage::Data {
                    stream_id: 1,
                    data: Bytes::from(vec![index; 64]),
                })
                .unwrap();
        }
        state
            .outgoing_tx
            .try_send(OutgoingMessage::Fin { stream_id: 1 })
            .unwrap();
        let (done, barrier) = oneshot::channel();
        state
            .outgoing_tx
            .try_send(OutgoingMessage::Flush { done })
            .unwrap();
        let (writer, mut reader) = tokio::io::duplex(7);
        let writing = tokio::spawn(ClientSessionState::writer_loop(
            Arc::downgrade(&state),
            writer,
            rx,
            state.close_notify.clone(),
        ));
        let reading = tokio::spawn(async move {
            let mut received = Vec::new();
            reader.read_to_end(&mut received).await.unwrap();
            BytesMut::from(received.as_slice())
        });
        barrier.await.unwrap();
        assert!(!state.send_padding.load(Ordering::Relaxed));
        state.close();
        writing.await.unwrap().unwrap();
        let mut received = reading.await.unwrap();
        for index in 0..5 {
            let frame = FrameCodec::decode(&mut received).unwrap().unwrap();
            assert_eq!(frame.cmd, Command::Psh);
            assert_eq!(frame.data.as_ref(), [index; 64]);
            if index < 2 {
                let padding = FrameCodec::decode(&mut received).unwrap().unwrap();
                assert_eq!(padding.cmd, Command::Waste);
            }
        }
        assert_eq!(
            FrameCodec::decode(&mut received).unwrap().unwrap().cmd,
            Command::Fin
        );
        assert!(received.is_empty());
    })
    .await
    .unwrap();
}

async fn open() -> (
    Arc<AnyTlsClientSession>,
    AnyTlsStream,
    tokio::io::DuplexStream,
) {
    let (transport, peer) = tokio::io::duplex(128);
    let session = AnyTlsClientSession::new(
        Box::new(transport),
        "test",
        Arc::new(parking_lot::RwLock::new(PaddingFactory::default_factory())),
    )
    .await
    .unwrap();
    let stream = session
        .open_stream(NetLocation::from_str("127.0.0.1:12345", None).unwrap())
        .await
        .unwrap();
    (session, stream, peer)
}

#[tokio::test]
async fn stalled_transport_backpressures_all_streams() {
    let (session, mut stream, peer) = open().await;
    let bytes = vec![1; 2 * 1024 * 1024];
    assert!(
        tokio::time::timeout(Duration::from_millis(50), stream.write_all(&bytes))
            .await
            .is_err()
    );
    assert!(session.state.outgoing_tx.capacity() <= STREAM_CHANNEL_BUFFER);
    drop(peer);
}

#[tokio::test]
async fn transport_eof_wakes_parked_reader() {
    let (session, mut stream, mut peer) = open().await;
    peer.shutdown().await.unwrap();
    let mut byte = [0];
    let result = tokio::time::timeout(Duration::from_secs(1), stream.read(&mut byte))
        .await
        .unwrap();
    assert_eq!(result.unwrap(), 0);
    assert!(session.state.streams.lock().is_empty());
}

#[tokio::test]
async fn dropping_last_owner_cancels_stalled_io() {
    let (session, mut stream, _peer) = open().await;
    stream.write_all(b"payload").await.unwrap();
    tokio::task::yield_now().await;
    let state = Arc::downgrade(&session.state);
    let tasks = session.tasks.clone();
    drop(session);
    drop(stream);
    tokio::time::timeout(Duration::from_secs(1), async {
        while tasks.iter().any(|task| !task.is_finished()) {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert!(state.upgrade().is_none());
}

#[tokio::test]
async fn local_completion_removes_registration_without_closing_the_session() {
    tokio::time::timeout(Duration::from_secs(2), async {
        let (session, mut stream, mut peer) = open().await;
        let exercise = async {
            assert_eq!(session.state.streams.lock().len(), 1);
            stream.shutdown().await.unwrap();
            assert!(session.state.streams.lock().is_empty());
            let next = session
                .open_stream(NetLocation::from_str("127.0.0.1:12345", None).unwrap())
                .await
                .unwrap();
            assert_eq!(session.state.streams.lock().len(), 1);
            drop(next);
            assert!(session.state.streams.lock().is_empty());
            assert!(!session.state.is_closed.load(Ordering::Relaxed));
            session.close();
        };
        let drain = async {
            tokio::io::copy(&mut peer, &mut tokio::io::sink())
                .await
                .unwrap();
        };
        tokio::join!(exercise, drain);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn cancelled_stream_open_retires_the_session() {
    let (session, mut stream, _peer) = open().await;
    assert!(
        tokio::time::timeout(
            Duration::from_millis(50),
            stream.write_all(&vec![0; 2 * 1024 * 1024])
        )
        .await
        .is_err()
    );
    let destination = NetLocation::from_str("127.0.0.1:12345", None).unwrap();
    assert!(
        tokio::time::timeout(Duration::from_millis(50), session.open_stream(destination))
            .await
            .is_err()
    );
    assert!(session.state.is_closed.load(Ordering::Relaxed));
    drop(stream);
}

#[tokio::test]
async fn shutdown_drains_data_after_a_cancelled_flush() {
    let (transport, mut peer) = tokio::io::duplex(64);
    let padding = Arc::new(parking_lot::RwLock::new(Arc::new(
        PaddingFactory::new(b"stop=1\n0=0-0").unwrap(),
    )));
    let session = AnyTlsClientSession::new(Box::new(transport), "test", padding)
        .await
        .unwrap();
    let mut stream = session
        .open_stream(NetLocation::from_str("127.0.0.1:12345", None).unwrap())
        .await
        .unwrap();
    stream.write_all(b"first").await.unwrap();
    assert!(
        tokio::time::timeout(Duration::from_millis(50), stream.flush())
            .await
            .is_err()
    );
    let reader = tokio::spawn(async move {
        let mut auth = [0; 34];
        peer.read_exact(&mut auth).await.unwrap();
        let mut bytes = Vec::new();
        peer.read_to_end(&mut bytes).await.unwrap();
        let mut buffer = BytesMut::from(bytes.as_slice());
        let mut payloads = Vec::new();
        let mut fin = false;
        while let Some(frame) = FrameCodec::decode(&mut buffer).unwrap() {
            if frame.cmd == Command::Psh {
                assert!(!fin);
                payloads.push(frame.data);
            }
            if frame.cmd == Command::Fin {
                fin = true;
            }
        }
        assert!(fin);
        assert_eq!(
            &payloads[1..],
            &[Bytes::from_static(b"first"), Bytes::from_static(b"second")]
        );
    });
    stream.write_all(b"second").await.unwrap();
    stream.shutdown().await.unwrap();
    drop(stream);
    drop(session);
    tokio::time::timeout(Duration::from_secs(1), reader)
        .await
        .unwrap()
        .unwrap();
}
