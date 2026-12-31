use super::*;

impl ClientSessionState {
    /// Writer loop - sends frames to the transport with padding
    ///
    /// Uses reusable buffers to minimize allocations in the hot path:
    /// - write_buf: for encoding frames
    /// - padding_buf: for constructing payload + padding in single writes
    ///
    /// Key optimizations:
    /// - Buffered messages (Settings + SYN + destination) sent as single TLS record
    /// - Padding frames concatenated with payload before write (single syscall)
    /// - Zero-allocation padding using put_bytes()
    pub(super) async fn writer_loop<W>(
        session_weak: std::sync::Weak<Self>,
        mut writer: W,
        mut outgoing_rx: mpsc::Receiver<OutgoingMessage>,
        close_notify: CancellationToken,
    ) -> io::Result<()>
    where
        W: tokio::io::AsyncWrite + Send + Unpin,
    {
        log::debug!("AnyTLS client writer loop started");

        // Pre-allocate write buffer for max frame size (64KB payload + header + margin)
        // This buffer is reused for all frames to avoid per-frame allocations
        let mut write_buf = BytesMut::with_capacity(65536 + FRAME_HEADER_SIZE + 64);

        // Pre-allocate padding buffer for combining payload + WASTE frames
        // Used to ensure single write() call per padding segment
        let mut padding_buf = BytesMut::with_capacity(65536 + FRAME_HEADER_SIZE * 2 + 64);
        let mut unflushed_bytes = 0;
        const FLUSH_BATCH_BYTES: usize = 256 * 1024;

        loop {
            let msg = tokio::select! {
                m = outgoing_rx.recv() => m,
                _ = close_notify.cancelled() => {
                    log::debug!("AnyTLS client writer loop: close_notify triggered");
                    break;
                }
            };

            let msg = match msg {
                Some(m) => m,
                None => break,
            };

            let session = match session_weak.upgrade() {
                Some(s) => s,
                None => {
                    log::debug!("AnyTLS client writer loop: session dropped, exiting");
                    break;
                }
            };

            if session.is_closed.load(Ordering::Relaxed) {
                break;
            }

            // Clear and reuse buffer for each frame
            write_buf.clear();

            match msg {
                OutgoingMessage::Flush { done } => {
                    writer.flush().await?;
                    unflushed_bytes = 0;
                    let _ = done.send(());
                }
                OutgoingMessage::Buffered { data } => {
                    // Send buffered frames as single TLS record to avoid fingerprinting
                    log::debug!("AnyTLS client writer: buffered frames {} bytes", data.len());
                    Self::write_with_padding(&session, &mut writer, &data, &mut padding_buf)
                        .await?;
                    writer.flush().await?;
                    unflushed_bytes = 0;
                }
                OutgoingMessage::Control {
                    cmd,
                    stream_id,
                    data,
                } => {
                    // Do not charge the previous lease's queued writes against
                    // the new stream's peer-response watchdog.
                    if cmd == Command::Syn
                        && stream_id >= 2
                        && session.peer_version.load(Ordering::Relaxed) >= 2
                    {
                        *session.open_deadline.lock() =
                            Some(tokio::time::Instant::now() + std::time::Duration::from_secs(3));
                        session.deadline_changed.notify_one();
                    }
                    Frame::with_data(cmd, stream_id, data).encode_into(&mut write_buf)?;
                    log::debug!(
                        "AnyTLS client writer: control frame {} bytes",
                        write_buf.len()
                    );
                    Self::write_with_padding(&session, &mut writer, &write_buf, &mut padding_buf)
                        .await?;
                    writer.flush().await?;
                    unflushed_bytes = 0;
                }
                OutgoingMessage::Data { stream_id, data } => {
                    let padding_active = session.send_padding.load(Ordering::Relaxed);
                    Frame::data(stream_id, data).encode_into(&mut write_buf)?;
                    log::debug!(
                        "AnyTLS client writer: stream {} data {} bytes",
                        stream_id,
                        write_buf.len()
                    );
                    Self::write_with_padding(&session, &mut writer, &write_buf, &mut padding_buf)
                        .await?;
                    unflushed_bytes += write_buf.len();
                    let quota_reached = unflushed_bytes >= FLUSH_BATCH_BYTES;
                    if padding_active || outgoing_rx.is_empty() || quota_reached {
                        writer.flush().await?;
                        unflushed_bytes = 0;
                    }
                    if quota_reached {
                        tokio::task::yield_now().await;
                    }
                }
                OutgoingMessage::Fin { stream_id } => {
                    Frame::control(Command::Fin, stream_id).encode_into(&mut write_buf)?;
                    log::debug!("AnyTLS client writer: stream {} FIN", stream_id);
                    Self::write_with_padding(&session, &mut writer, &write_buf, &mut padding_buf)
                        .await?;
                    writer.flush().await?;
                    unflushed_bytes = 0;

                    let mut streams = session.streams.lock();
                    streams.remove(&stream_id);
                }
            }
        }
        log::debug!("AnyTLS client writer loop: channel closed, exiting");
        Ok(())
    }

    /// Write data with padding applied (client-side padding)
    ///
    /// Key optimizations for protocol conformance and performance:
    /// 1. Payload + padding are concatenated BEFORE write (single TLS record)
    /// 2. Uses put_bytes() for zero-fill (no Vec allocation)
    /// 3. Reuses padding_buf across calls
    ///
    /// This matches the reference Go implementation which uses slices.Concat()
    /// to combine payload and padding before writing.
    pub(super) async fn write_with_padding<W>(
        session: &Arc<Self>,
        writer: &mut W,
        data: &[u8],
        padding_buf: &mut BytesMut,
    ) -> io::Result<()>
    where
        W: tokio::io::AsyncWrite + Send + Unpin,
    {
        use crate::protocol::anytls::anytls_padding::CHECK_MARK;

        if !session.send_padding.load(Ordering::Relaxed) {
            return writer.write_all(data).await;
        }

        let pkt = session.pkt_counter.fetch_add(1, Ordering::Relaxed) + 1;
        let padding = session.padding.read().clone();

        if pkt >= padding.stop() {
            session.send_padding.store(false, Ordering::Relaxed);
            return writer.write_all(data).await;
        }

        let pkt_sizes = padding.generate_record_payload_sizes(pkt);
        let mut remaining = data;

        for size in pkt_sizes {
            if size == CHECK_MARK {
                if remaining.is_empty() {
                    break;
                }
                continue;
            }

            let size = size as usize;
            let payload_len = remaining.len();

            if payload_len > size {
                writer.write_all(&remaining[..size]).await?;
                remaining = &remaining[size..];
            } else if payload_len > 0 {
                let padding_budget = size - payload_len;
                if padding_budget > FRAME_HEADER_SIZE {
                    // Payload and padding share one write to preserve TLS record boundaries.
                    padding_buf.clear();
                    padding_buf.reserve(size);
                    padding_buf.extend_from_slice(remaining);
                    append_padding(padding_buf, padding_budget, true);
                    writer.write_all(padding_buf).await?;
                } else {
                    writer.write_all(remaining).await?;
                }
                remaining = &[];
            } else {
                padding_buf.clear();
                padding_buf.reserve(FRAME_HEADER_SIZE + size);
                append_padding(padding_buf, size, false);
                writer.write_all(padding_buf).await?;
            }
        }

        if !remaining.is_empty() {
            writer.write_all(remaining).await?;
        }

        Ok(())
    }
}
