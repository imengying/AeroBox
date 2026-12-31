use super::*;

impl ClientSessionState {
    /// Reader loop - receives frames from the transport
    pub(super) async fn reader_loop<R>(
        session_weak: std::sync::Weak<Self>,
        mut reader: R,
        close_notify: CancellationToken,
    ) -> io::Result<()>
    where
        R: tokio::io::AsyncRead + Send + Unpin,
    {
        log::debug!("AnyTLS client reader loop started");
        let mut buffer = BytesMut::with_capacity(8192);
        let mut header_received = false;

        loop {
            // Scope for the strong reference to session
            let has_closed = {
                let session = match session_weak.upgrade() {
                    Some(s) => s,
                    None => {
                        log::debug!("AnyTLS client reader loop: session dropped, exiting");
                        return Ok(());
                    }
                };

                if session.is_closed.load(Ordering::Relaxed) {
                    log::debug!("AnyTLS client reader loop: session closed, exiting");
                    return Ok(());
                }

                // Decode any frames already in buffer
                while buffer.len() >= FRAME_HEADER_SIZE {
                    if !header_received {
                        // A header proves liveness even if its payload arrives slowly.
                        // Count it only once: a later lease may re-arm during the payload.
                        *session.open_deadline.lock() = None;
                        header_received = true;
                    }
                    let Some(frame) = FrameCodec::decode(&mut buffer)? else {
                        break;
                    };
                    header_received = false;
                    log::debug!(
                        "AnyTLS client received frame: {:?} stream={} len={}",
                        frame.cmd,
                        frame.stream_id,
                        frame.data.len()
                    );
                    if let Err(e) = session.handle_frame(frame).await {
                        log::warn!("AnyTLS client error handling frame: {}", e);
                        return Err(e);
                    }
                }

                false
            };

            if has_closed {
                return Ok(());
            }

            // DO NOT hold `session` (strong Arc) across `reader.read_buf().await`.
            // Because if we hold the Arc, the Drop impl will never be called when the stream disconnects!
            // Wait for new data or close_notify
            let read_result = tokio::select! {
                res = reader.read_buf(&mut buffer) => res,
                _ = close_notify.cancelled() => {
                    log::debug!("AnyTLS client reader loop: close_notify triggered");
                    return Ok(());
                }
            };

            let n = read_result?;
            if n == 0 {
                log::debug!("AnyTLS client reader loop: connection closed (EOF)");
                // Once reader gets EOF from upstream, TLS connection is dead.
                // Re-upgrade to signal writer loop
                if let Some(session) = session_weak.upgrade() {
                    session.is_closed.store(true, Ordering::Relaxed);
                    session.close_notify.cancel();
                }
                return Ok(()); // Connection closed
            }
            log::debug!("AnyTLS client reader: read {} bytes", n);
        }
    }

    /// Handle a received frame
    pub(super) async fn handle_frame(&self, frame: Frame) -> io::Result<()> {
        match frame.cmd {
            Command::Psh => {
                // Data for a stream
                if frame.data.is_empty() {
                    return Ok(());
                }

                let tx = {
                    let streams = self.streams.lock();
                    streams
                        .get(&frame.stream_id)
                        .map(|entry| entry.sender.clone())
                };

                if let Some(tx) = tx {
                    if tx.send(frame.data).await.is_err() {
                        log::trace!("Stream {} channel closed", frame.stream_id);
                    }
                } else {
                    log::trace!("Data for unknown stream {}", frame.stream_id);
                }
            }

            Command::Fin => {
                // Stream closed by server
                let entry = {
                    let mut streams = self.streams.lock();
                    streams.remove(&frame.stream_id)
                };

                // Dropping the sender preserves queued data without blocking
                // the session reader on an EOF sentinel in a full channel.
                if let Some(entry) = entry {
                    entry.lifecycle.finish(None);
                }
            }

            Command::SynAck => {
                if !frame.data.is_empty() {
                    let entry = self.streams.lock().remove(&frame.stream_id);
                    if let Some(entry) = entry {
                        if self
                            .outgoing_tx
                            .try_send(OutgoingMessage::Fin {
                                stream_id: frame.stream_id,
                            })
                            .is_err()
                        {
                            self.close();
                        }
                        entry
                            .lifecycle
                            .finish(Some(String::from_utf8_lossy(&frame.data).into_owned()));
                    }
                }
            }

            Command::ServerSettings => {
                // Server settings response (v2)
                let settings = StringMap::from_bytes(&frame.data);
                if let Some(v) = settings.get("v").and_then(|s| s.parse::<u8>().ok()) {
                    self.peer_version.store(v, Ordering::Relaxed);
                    log::debug!("AnyTLS server version: {}", v);
                }
            }

            Command::UpdatePaddingScheme => match PaddingFactory::new(&frame.data) {
                Ok(padding) => *self.padding.write() = Arc::new(padding),
                Err(error) => log::debug!("Ignoring invalid AnyTLS padding update: {error}"),
            },

            Command::Alert => {
                // Server alert - fatal
                let msg = String::from_utf8_lossy(&frame.data);
                log::warn!("AnyTLS server alert: {}", msg);
                self.is_closed.store(true, Ordering::Relaxed);
                return Err(io::Error::new(
                    io::ErrorKind::ConnectionAborted,
                    format!("Server alert: {}", msg),
                ));
            }

            Command::HeartRequest => {
                // Respond to heartbeat
                let _ = self
                    .send_control_frame(Command::HeartResponse, frame.stream_id, Bytes::new())
                    .await;
            }

            Command::HeartResponse => {
                // Heartbeat response - acknowledge
                log::trace!("AnyTLS heartbeat response received");
            }

            Command::Waste => {
                // Padding - discard
            }

            _ => {
                log::debug!("Unexpected command: {:?}", frame.cmd);
            }
        }

        Ok(())
    }
}
