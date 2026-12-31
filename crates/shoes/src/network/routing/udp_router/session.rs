use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use log::{debug, warn};
use tokio::time::Instant;

use super::types::{
    InboundPacket, KeyState, LookupKey, PendingSessionCreate, PendingShutdown, PendingWrite,
    PendingWriteBuffer, RoutingSession, SessionCreateFuture, SessionCreateResult, SessionLookup,
    StartupPacket,
};
use super::{
    MAX_PENDING_SHUTDOWNS, PING_IDLE_THRESHOLD, SESSION_SETUP_TIMEOUT, SESSION_TIMEOUT_SECS,
    SHUTDOWN_TIMEOUT, SessionKey, UdpRouter,
};
use crate::network::client_proxy_selector::IngressTarget;
use crate::network::routing::ingress::connect_prepared_udp;
use crate::transport::async_stream::{AsyncMessageStream, AsyncPing, AsyncShutdownMessage};

impl UdpRouter<'_> {
    /// Drain pending session shutdowns (best-effort, non-blocking)
    pub(super) fn drain_remote_shutdowns(&mut self, cx: &mut Context<'_>) {
        let count = self.pending_shutdowns.len();
        for _ in 0..count {
            let mut pending = self.pending_shutdowns.pop_front().unwrap();
            if pending
                .cancelled
                .as_mut()
                .is_some_and(|cancelled| cancelled.as_mut().poll(cx).is_ready())
            {
                continue;
            }
            if pending.deadline.as_mut().poll(cx).is_pending()
                && Pin::new(&mut pending.stream)
                    .poll_shutdown_message(cx)
                    .is_pending()
            {
                self.pending_shutdowns.push_back(pending);
            }
            // If Ready (success or error), stream is dropped
        }
    }

    pub(super) fn drain_closed_server_sessions(&mut self) {
        while let Some(session_id) = self.server.take_closed_session() {
            let state = match &mut self.session_lookup {
                SessionLookup::BySessionId(map) => map.remove(&session_id),
                SessionLookup::ByDestination(_) => unreachable!(),
            };

            match state {
                Some(KeyState::Active(id)) => self.cancel_session(id),
                Some(KeyState::Pending) => {
                    if let Some(index) = self.pending_creates.iter().position(|pending| {
                        matches!(
                            pending.lookup_key,
                            LookupKey::SessionId(id) if id == session_id
                        )
                    }) {
                        self.pending_creates.swap_remove(index);
                    }
                }
                None => {}
            }
        }
    }

    /// Poll pending session creates
    #[inline]
    pub(super) fn poll_pending_creates(&mut self, cx: &mut Context<'_>) -> bool {
        let mut made_progress = false;

        // Iterate backwards so swap_remove doesn't invalidate indices
        for i in (0..self.pending_creates.len()).rev() {
            made_progress |= self.poll_pending_create(cx, i);
        }

        made_progress
    }

    #[inline]
    pub(super) fn poll_pending_create(&mut self, cx: &mut Context<'_>, i: usize) -> bool {
        let result = match self.pending_creates[i].future.as_mut().poll(cx) {
            Poll::Ready(result) => result,
            Poll::Pending => {
                return false;
            }
        };

        let pending = self.pending_creates.swap_remove(i);

        let PendingSessionCreate {
            lookup_key,
            destination,
            session_id,
            packets,
            future: _,
            cache_policy_failure,
        } = pending;

        match result {
            Ok(SessionCreateResult {
                permit,
                remote,
                reply_identity,
            }) => {
                debug!(
                    "Session created for {} (resolved to {})",
                    destination, reply_identity
                );

                let id = self.next_session_id;
                self.next_session_id += 1;

                // Update lookup map
                let pending_key_state = match (&mut self.session_lookup, &lookup_key) {
                    (SessionLookup::ByDestination(map), LookupKey::Destination(dest)) => {
                        map.insert(dest.clone(), KeyState::Active(id))
                    }
                    (SessionLookup::BySessionId(map), LookupKey::SessionId(sid)) => {
                        map.insert(*sid, KeyState::Active(id))
                    }
                    _ => unreachable!(),
                };
                debug_assert!(matches!(pending_key_state.unwrap(), KeyState::Pending));

                let mut session = RoutingSession::new(
                    destination,
                    session_id,
                    reply_identity,
                    lookup_key,
                    remote,
                );
                session.permit = Some(permit);

                // TODO: part of constructor, we now know the id in advance
                let expiry_key = self
                    .expiry_queue
                    .insert(id, Duration::from_secs(SESSION_TIMEOUT_SECS));
                session.expiry_key = Some(expiry_key);

                session.in_remote_write_queue = packets.len();
                for packet in packets {
                    self.remote_write_queue.push_back(PendingWrite {
                        id,
                        len: packet.data.len(),
                        buf: PendingWriteBuffer::Startup(packet),
                    });
                }
                // Creation can finish after this poll's cancellation sweep.
                let cancelled = session
                    .cancelled
                    .as_mut()
                    .is_some_and(|cancelled| cancelled.as_mut().poll(cx).is_ready());
                self.sessions.insert(id, session);
                if cancelled {
                    self.cancel_session(id);
                }
                true
            }
            Err(e) => {
                let policy_block = crate::network::routing::ingress::is_policy_block(&e);
                if policy_block {
                    debug!("Blocked UDP session for {}: {}", destination, e);
                } else {
                    warn!("Failed to create session for {}: {}", destination, e);
                }
                if cache_policy_failure && policy_block {
                    // Mark as blocked
                    self.blocked.put(destination.clone(), ());
                }
                // Remove from pending in lookup
                match (&mut self.session_lookup, &lookup_key) {
                    (SessionLookup::ByDestination(map), LookupKey::Destination(dest)) => {
                        map.remove(dest);
                    }
                    (SessionLookup::BySessionId(map), LookupKey::SessionId(sid)) => {
                        map.remove(sid);
                    }
                    _ => unreachable!(),
                }
                false
            }
        }
    }

    /// Start session creation
    #[inline]
    pub(super) fn start_session_creation(
        &mut self,
        cx: &mut Context<'_>,
        packet: InboundPacket,
        data: &[u8],
    ) {
        let mut prepared = match self.selector.prepare(packet.destination.clone().into()) {
            Ok(target) => target,
            Err(error) => {
                debug!(
                    "Cannot prepare UDP destination {}: {error}",
                    packet.destination
                );
                return;
            }
        };
        crate::network::routing::ingress::classify_target(&self.selector, &mut prepared, data);
        // The destination alone cannot cache a block that depends on the first datagram.
        let cache_policy_failure = !self.selector.has_protocol_rules()
            && matches!(&prepared, IngressTarget::Forward(target) if !target.is_fake_dns());
        if cache_policy_failure && self.blocked.get(&packet.destination).is_some() {
            return;
        }
        let Some(permit) = crate::runtime::resources::try_stream() else {
            return;
        };
        let Some(packet_data) = self.retain_startup_packet(data) else {
            return;
        };
        let InboundPacket {
            destination,
            session_id,
        } = packet;

        let lookup_key = match &mut self.session_lookup {
            SessionLookup::ByDestination(map) => {
                map.insert(destination.clone(), KeyState::Pending);
                LookupKey::Destination(destination.clone())
            }
            SessionLookup::BySessionId(map) => {
                map.insert(packet.session_id, KeyState::Pending);
                LookupKey::SessionId(packet.session_id)
            }
        };

        debug!("Creating session for {}", destination);

        let selector = Arc::clone(&self.selector);
        let resolver = Arc::clone(&self.resolver);
        let require_ip_reply =
            !selector.fake_dns_enabled() || !self.server.supports_hostname_source();

        let source = self.server.peer_addr();
        let future: SessionCreateFuture = Box::pin(async move {
            let setup =
                connect_prepared_udp(&selector, prepared, &resolver, require_ip_reply, source)
                    .await?;
            Ok(SessionCreateResult {
                permit,
                remote: setup.stream,
                reply_identity: setup.reply_identity,
            })
        });

        let index = self.pending_creates.len();
        let future = Box::pin(async move {
            tokio::time::timeout(SESSION_SETUP_TIMEOUT, future)
                .await
                .map_err(|_| {
                    io::Error::new(io::ErrorKind::TimedOut, "UDP session setup timed out")
                })?
        });
        self.pending_creates.push(PendingSessionCreate {
            cache_policy_failure,
            lookup_key,
            destination,
            session_id,
            packets: vec![packet_data],
            future,
        });
        let _ = self.poll_pending_create(cx, index);
    }

    pub(super) fn retain_startup_packet(&mut self, data: &[u8]) -> Option<StartupPacket> {
        let slot = self.startup_slots.acquire(1)?;
        let bytes = self.startup_bytes.acquire(data.len())?;
        self.startup_admitted += 1;
        Some(StartupPacket {
            data: data.into(),
            _bytes: bytes,
            _slot: slot,
        })
    }

    /// Remove a session (split-borrow friendly version)
    #[inline]
    pub(super) fn remove_session(&mut self, id: SessionKey) {
        let Some(session) = self.take_session(id) else {
            return;
        };

        self.queue_shutdown(session.remote, session.permit);
    }

    pub(super) fn queue_shutdown(
        &mut self,
        stream: Box<dyn AsyncMessageStream>,
        permit: Option<crate::runtime::resources::BudgetPermit>,
    ) {
        if self.pending_shutdowns.len() >= MAX_PENDING_SHUTDOWNS {
            self.pending_shutdowns.pop_front();
        }
        self.pending_shutdowns.push_back(PendingShutdown {
            cancelled: stream
                .flow()
                .map(|flow| Box::pin(flow.cancel.clone().cancelled_owned())),
            _permit: permit,
            stream,
            deadline: Box::pin(tokio::time::sleep(SHUTDOWN_TIMEOUT)),
        });
    }

    #[inline]
    pub(super) fn cancel_session(&mut self, id: SessionKey) {
        drop(self.take_session(id));
    }

    #[inline]
    fn take_session(&mut self, id: SessionKey) -> Option<RoutingSession> {
        let mut session = self.sessions.swap_remove(&id)?;

        debug!("Session removed: {}", session.destination);

        let count = self.remote_write_queue.len();
        for _ in 0..count {
            let pending = self.remote_write_queue.pop_front().unwrap();
            if pending.id == id {
                pending.buf.release(&mut self.remote_write_pool);
            } else {
                self.remote_write_queue.push_back(pending);
            }
        }

        // Cancel expiry timer
        if let Some(key) = session.expiry_key.take() {
            self.expiry_queue.remove(&key);
        }

        // Remove from lookup map
        match (&mut self.session_lookup, &session.lookup_key) {
            (SessionLookup::ByDestination(map), LookupKey::Destination(dest)) => {
                map.remove(dest);
            }
            (SessionLookup::BySessionId(map), LookupKey::SessionId(sid)) => {
                map.remove(sid);
            }
            _ => unreachable!(),
        }

        Some(session)
    }

    /// Process expired sessions
    pub(super) fn process_expired(&mut self, cx: &mut Context<'_>) {
        while let Poll::Ready(Some(expired)) = self.expiry_queue.poll_expired(cx) {
            let id = expired.into_inner();
            // Clear expiry_key since poll_expired already removed it from the queue
            if let Some(session) = self.sessions.get_mut(&id) {
                debug!("Session expired: {}", session.destination);
                session.expiry_key = None;
            }
            self.remove_session(id);
        }
    }

    /// Mark idle sessions for pinging
    pub(super) fn write_server_ping(&mut self, cx: &mut Context<'_>) -> bool {
        let now = Instant::now();

        if self.server.supports_ping()
            && self.server_write_queue.is_empty()
            && now.duration_since(self.last_server_write) >= PING_IDLE_THRESHOLD
        {
            match self.server.poll_write_ping(cx) {
                Poll::Ready(Ok(_wrote_ping)) => {
                    // Reset regardless of if ping was written, if false, it means that the
                    // stream was already busy and it's unnecessary
                    debug!("Sent ping to server stream");
                    return true;
                }
                Poll::Ready(Err(e)) => {
                    debug!("server ping error: {}", e);
                    self.set_server_write_eof();
                }
                Poll::Pending => {
                    // Skip and wait for next ping interval
                }
            }
        }

        false
    }

    pub(super) fn write_remote_pings(&mut self, cx: &mut Context<'_>) -> bool {
        let now = Instant::now();
        let mut made_progress = false;

        // Mark idle sessions for pinging
        for (&id, session) in &mut self.sessions {
            if session.remote.supports_ping()
                && session.in_remote_write_queue == 0
                && now.duration_since(session.last_write) >= PING_IDLE_THRESHOLD
            {
                // Try to send ping immediately
                match Pin::new(&mut session.remote).poll_write_ping(cx) {
                    Poll::Ready(Ok(_wrote_ping)) => {
                        debug!("Sent ping to {}", session.destination);
                        made_progress = true;
                        session.last_write = now;
                        if !session.in_remote_flush_queue {
                            session.in_remote_flush_queue = true;
                            self.remote_flush_queue.push_back(id);
                        }
                    }
                    Poll::Ready(Err(e)) => {
                        debug!("remote ping error: {}", e);
                        session.remote_write_eof = true;
                        if session.should_remove() {
                            self.sessions_to_remove.insert(id);
                        }
                    }
                    Poll::Pending => {
                        // Skip and wait for next ping interval
                    }
                }
            }
        }

        made_progress
    }
}
