use super::*;

impl ClientSessionState {
    pub(super) fn spawn_tasks<R, W>(
        session: Arc<Self>,
        reader: R,
        writer: W,
        outgoing_rx: mpsc::Receiver<OutgoingMessage>,
    ) -> Vec<tokio::task::AbortHandle>
    where
        R: tokio::io::AsyncRead + Send + Unpin + 'static,
        W: tokio::io::AsyncWrite + Send + Unpin + 'static,
    {
        let writer_state = Arc::clone(&session);
        let writer_task = crate::runtime::network_tasks::spawn(async move {
            tokio::select! {
                result = Self::writer_loop(
                    Arc::downgrade(&writer_state), writer, outgoing_rx,
                    writer_state.close_notify.clone(),
                ) => {
                    if let Err(e) = result {
                        log::debug!("AnyTLS client writer ended: {e}");
                    }
                }
                _ = writer_state.close_notify.cancelled() => {}
            }
            writer_state.close();
        });
        let watchdog_task =
            crate::runtime::network_tasks::spawn(Self::watchdog_loop(Arc::clone(&session)));
        let reader_task = crate::runtime::network_tasks::spawn(async move {
            tokio::select! {
                result = Self::reader_loop(
                    Arc::downgrade(&session), reader, session.close_notify.clone(),
                ) => {
                    if let Err(e) = result {
                        log::debug!("AnyTLS client reader ended: {e}");
                    }
                }
                _ = session.close_notify.cancelled() => {}
            }
            session.close();
        });
        vec![
            writer_task.abort_handle(),
            reader_task.abort_handle(),
            watchdog_task.abort_handle(),
        ]
    }

    pub(super) async fn watchdog_loop(session: Arc<Self>) {
        loop {
            let changed = session.deadline_changed.notified();
            let deadline = *session.open_deadline.lock();
            tokio::select! {
                _ = session.close_notify.cancelled() => return,
                _ = changed => {},
                _ = async {
                    match deadline {
                        Some(deadline) => tokio::time::sleep_until(deadline).await,
                        None => std::future::pending().await,
                    }
                } => {
                    let expired = {
                        let deadline = session.open_deadline.lock();
                        let expired = deadline.is_some_and(|deadline| deadline <= tokio::time::Instant::now());
                        if expired {
                            session.is_closed.store(true, Ordering::Relaxed);
                        }
                        expired
                    };
                    if expired {
                        session.close();
                        return;
                    }
                }
            }
        }
    }
}
