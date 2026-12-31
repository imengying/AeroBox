use std::future::Future;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use rustc_hash::FxHashMap;
use tokio::io::ReadBuf;
use tokio::time::Instant;
use tokio_util::time::{DelayQueue, delay_queue};

use super::{MAX_UDP_PACKET_SIZE, SESSION_TIMEOUT_SECS, SessionKey};
use crate::address::NetLocation;
use crate::transport::async_stream::{
    AsyncFlushMessage, AsyncMessageStream, AsyncPing, AsyncReadSessionMessage,
    AsyncReadTargetedMessage, AsyncSessionMessageStream, AsyncShutdownMessageExt,
    AsyncTargetedMessageStream, AsyncWriteSessionMessage, AsyncWriteSourcedMessage,
    MessageSessionId,
};
use crate::util::allocate_vec;

/// Lazy buffer pool for backpressure management.
///
/// Buffers are created on-demand up to max_count, then reused.
/// Acquired buffers are either released immediately (if write succeeds)
/// or moved into a queue (zero-copy).
pub(super) struct BufferPool {
    pub(super) buffers: Vec<Box<[u8]>>,
    max_count: usize,
    pub(super) created_count: usize,
}

impl BufferPool {
    pub(super) fn new(max_count: usize) -> Self {
        Self {
            buffers: Vec::with_capacity(max_count),
            max_count,
            created_count: 0,
        }
    }

    #[inline]
    pub(super) fn acquire(&mut self) -> Option<Box<[u8]>> {
        if let Some(buf) = self.buffers.pop() {
            return Some(buf);
        }

        if self.created_count < self.max_count {
            self.created_count += 1;
            Some(allocate_vec(MAX_UDP_PACKET_SIZE).into_boxed_slice())
        } else {
            None
        }
    }

    #[inline]
    pub(super) fn release(&mut self, buf: Box<[u8]>) {
        self.buffers.push(buf);
    }

    #[inline]
    pub(super) fn deallocate(&mut self) {
        let buffers = std::mem::take(&mut self.buffers);
        self.created_count -= buffers.len();
    }
}

/// State of a session key in the lookup map
pub(super) enum KeyState {
    /// Session exists with this ID
    Active(SessionKey),
    /// Session creation in progress
    Pending,
}

/// How to look up the session for a packet
#[derive(Clone)]
pub(super) enum LookupKey {
    /// For Targeted streams: use destination
    Destination(NetLocation),
    /// For SessionBased streams: use protocol session_id
    SessionId(MessageSessionId),
}

/// Session lookup strategy - determined by server stream type
pub(super) enum SessionLookup {
    /// For Targeted: destination -> KeyState
    ByDestination(FxHashMap<NetLocation, KeyState>),
    /// For SessionBased: session_id -> KeyState
    BySessionId(FxHashMap<MessageSessionId, KeyState>),
}

/// A routing session (one per unique flow)
pub(super) struct RoutingSession {
    pub(super) cancelled: Option<Pin<Box<tokio_util::sync::WaitForCancellationFutureOwned>>>,
    pub(super) permit: Option<crate::runtime::resources::BudgetPermit>,
    /// The destination this session routes to
    pub(super) destination: NetLocation,

    /// The session's session id if this is a session UDP stream
    pub(super) session_id: MessageSessionId,

    /// Original protocol destination, independent of restoration and overrides.
    pub(super) reply_identity: NetLocation,

    /// The lookup key for this session (needed for removal from lookup map)
    pub(super) lookup_key: LookupKey,

    /// The remote connection
    pub(super) remote: Box<dyn AsyncMessageStream>,

    /// Count of pending writes in remote_write_queue for this session
    pub(super) in_remote_write_queue: usize,

    /// Is there a pending flush?
    pub(super) in_remote_flush_queue: bool,

    /// Count of pending responses in server_write_queue for this session
    pub(super) in_server_write_queue: usize,

    /// Key for DelayQueue (to cancel/reset expiry timer)
    pub(super) expiry_key: Option<delay_queue::Key>,

    /// Remote read returned EOF or error
    pub(super) remote_read_eof: bool,

    /// Remote write returned error
    pub(super) remote_write_eof: bool,

    /// Last time we wrote to the remote (for ping decisions)
    pub(super) last_write: Instant,

    /// Last iteration when expiry was reset (to avoid redundant resets)
    pub(super) last_expiry_iteration: usize,
}

impl RoutingSession {
    pub(super) fn new(
        destination: NetLocation,
        session_id: MessageSessionId,
        reply_identity: NetLocation,
        lookup_key: LookupKey,
        remote: Box<dyn AsyncMessageStream>,
    ) -> Self {
        let cancelled = remote
            .flow()
            .map(|flow| Box::pin(flow.cancel.clone().cancelled_owned()));
        Self {
            cancelled,
            permit: None,
            destination,
            session_id,
            reply_identity,
            lookup_key,
            remote,
            in_remote_write_queue: 0,
            in_remote_flush_queue: false,
            in_server_write_queue: 0,
            expiry_key: None,
            remote_read_eof: false,
            remote_write_eof: false,
            last_write: Instant::now(),
            last_expiry_iteration: 0,
        }
    }

    /// Check if session should be removed.
    #[inline]
    pub(super) fn should_remove(&self) -> bool {
        self.remote_read_eof && self.remote_write_eof
    }

    /// Reset session expiry timer (skips if already reset this iteration)
    #[inline]
    pub(super) fn reset_expiry(
        &mut self,
        expiry_queue: &mut DelayQueue<SessionKey>,
        _id: SessionKey,
        iteration: usize,
    ) {
        if self.last_expiry_iteration == iteration {
            return;
        }
        self.last_expiry_iteration = iteration;

        if let Some(ref key) = self.expiry_key {
            expiry_queue.reset(key, Duration::from_secs(SESSION_TIMEOUT_SECS));
        }
    }
}

/// A pending write waiting to be sent to remote
pub(super) struct PendingWrite {
    pub(super) id: SessionKey,
    pub(super) buf: PendingWriteBuffer,
    pub(super) len: usize,
}

pub(super) struct StartupPacket {
    pub(super) data: Box<[u8]>,
    pub(super) _bytes: crate::runtime::resources::BudgetPermit,
    pub(super) _slot: crate::runtime::resources::BudgetPermit,
}

pub(super) enum PendingWriteBuffer {
    Pooled(Box<[u8]>),
    Startup(StartupPacket),
}

impl PendingWriteBuffer {
    pub(super) fn as_slice(&self) -> &[u8] {
        match self {
            Self::Pooled(buf) => buf,
            Self::Startup(packet) => &packet.data,
        }
    }

    pub(super) fn release(self, pool: &mut BufferPool) {
        // Compact startup storage must never enter the fixed-size receive pool.
        if let Self::Pooled(buf) = self {
            pool.release(buf);
        }
    }
}

pub(super) struct PendingResponse {
    pub(super) id: SessionKey,
    pub(super) buf: Box<[u8]>,
    pub(super) len: usize,
    pub(super) source: NetLocation,
    pub(super) session_id: MessageSessionId,
}

/// Server stream variants - unified via enum
pub enum ServerStream {
    /// SOCKS5 UDP, Shadowsocks UoT, etc.
    Targeted(Box<dyn AsyncTargetedMessageStream>),
    /// XUDP (VLESS/VMess)
    Session(Box<dyn AsyncSessionMessageStream>),
}

impl ServerStream {
    pub(super) fn peer_addr(&self) -> Option<std::net::SocketAddr> {
        match self {
            Self::Targeted(stream) => stream.peer_addr(),
            Self::Session(stream) => stream.peer_addr(),
        }
    }

    pub(super) fn supports_hostname_source(&self) -> bool {
        match self {
            Self::Targeted(stream) => stream.supports_hostname_source(),
            Self::Session(_) => true,
        }
    }

    pub(super) fn eof_on_empty(&self) -> bool {
        match self {
            Self::Targeted(stream) => stream.targeted_eof_on_empty(),
            Self::Session(_) => true,
        }
    }

    pub(super) fn poll_read_message(
        &mut self,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<InboundPacket>> {
        match self {
            ServerStream::Targeted(stream) => Pin::new(stream)
                .poll_read_targeted_message(cx, buf)
                .map_ok(|destination| InboundPacket {
                    destination,
                    session_id: 0,
                }),
            ServerStream::Session(stream) => Pin::new(stream)
                .poll_read_session_message(cx, buf)
                .map_ok(|(session_id, destination)| InboundPacket {
                    destination,
                    session_id,
                }),
        }
    }

    pub(super) fn poll_write_message(
        &mut self,
        cx: &mut Context<'_>,
        data: &[u8],
        source: &NetLocation,
        session_id: MessageSessionId,
    ) -> Poll<io::Result<()>> {
        match self {
            ServerStream::Targeted(stream) => {
                Pin::new(stream).poll_write_sourced_message(cx, data, source)
            }
            ServerStream::Session(stream) => {
                Pin::new(stream).poll_write_session_message(cx, session_id, data, source)
            }
        }
    }

    pub(super) fn supports_ping(&self) -> bool {
        match self {
            ServerStream::Targeted(stream) => stream.supports_ping(),
            ServerStream::Session(stream) => stream.supports_ping(),
        }
    }

    pub(super) fn poll_write_ping(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<bool>> {
        match self {
            ServerStream::Targeted(stream) => Pin::new(stream).poll_write_ping(cx),
            ServerStream::Session(stream) => Pin::new(stream).poll_write_ping(cx),
        }
    }

    pub(super) fn poll_flush_message(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self {
            ServerStream::Targeted(stream) => Pin::new(stream).poll_flush_message(cx),
            ServerStream::Session(stream) => Pin::new(stream).poll_flush_message(cx),
        }
    }

    pub(super) async fn shutdown_message(&mut self) -> io::Result<()> {
        match self {
            ServerStream::Targeted(stream) => stream.shutdown_message().await,
            ServerStream::Session(stream) => stream.shutdown_message().await,
        }
    }

    pub(super) fn take_closed_session(&mut self) -> Option<MessageSessionId> {
        match self {
            ServerStream::Targeted(_) => None,
            ServerStream::Session(stream) => stream.take_closed_session(),
        }
    }
}

impl std::fmt::Debug for ServerStream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ServerStream::Targeted(_) => f.debug_struct("Targeted").finish_non_exhaustive(),
            ServerStream::Session(_) => f.debug_struct("Session").finish_non_exhaustive(),
        }
    }
}

/// Packet info extracted from server stream
pub(super) struct InboundPacket {
    pub(super) destination: NetLocation,
    pub(super) session_id: MessageSessionId,
}

/// Result of session creation
pub(super) struct SessionCreateResult {
    pub(super) permit: crate::runtime::resources::BudgetPermit,
    pub(super) remote: Box<dyn AsyncMessageStream>,
    pub(super) reply_identity: NetLocation,
}

/// Type alias for the session creation future
pub(super) type SessionCreateFuture =
    Pin<Box<dyn Future<Output = io::Result<SessionCreateResult>> + Send>>;

/// Pending session creation state
pub(super) struct PendingSessionCreate {
    pub(super) cache_policy_failure: bool,
    pub(super) lookup_key: LookupKey,
    pub(super) destination: NetLocation,
    pub(super) session_id: MessageSessionId,
    pub(super) packets: Vec<StartupPacket>,
    pub(super) future: SessionCreateFuture,
}

pub(super) struct PendingShutdown {
    pub(super) cancelled: Option<Pin<Box<tokio_util::sync::WaitForCancellationFutureOwned>>>,
    pub(super) _permit: Option<crate::runtime::resources::BudgetPermit>,
    pub(super) stream: Box<dyn AsyncMessageStream>,
    pub(super) deadline: Pin<Box<tokio::time::Sleep>>,
}
