//! AnyTLS Client Implementation
//!
//! Provides AnyTLS client support for outbound connections.
//! Creates multiplexed streams over a single TLS connection.

use aerobox_primitives::digest::{SHA256, digest};
use bytes::{Bytes, BytesMut};
use parking_lot::Mutex;
use std::collections::HashMap;
use std::io;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU32, Ordering};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{Notify, mpsc, oneshot};
use tokio_util::sync::CancellationToken;

use crate::address::NetLocation;
use crate::protocol::anytls::anytls_padding::{PaddingFactory, SharedPadding, append_padding};
use crate::protocol::anytls::anytls_stream::{
    AnyTlsStream, STREAM_CHANNEL_BUFFER, StreamLifecycle,
};
use crate::protocol::anytls::anytls_types::{
    Command, FRAME_HEADER_SIZE, Frame, FrameCodec, StringMap,
};
use crate::protocol::socks_handler::write_location_to_vec;
use crate::transport::async_stream::AsyncStream;

mod reader;
mod tasks;
mod writer;

/// Outgoing message types for the unified writer channel
pub(super) enum OutgoingMessage {
    /// Buffered frames (Settings + SYN + destination) - sent as single TLS record
    /// This is used for the first stream to avoid fingerprinting
    Buffered {
        data: Bytes,
    },
    /// Control frame (Settings, SYN, etc.) - encoded in writer loop
    Control {
        cmd: Command,
        stream_id: u32,
        data: Bytes,
    },
    /// Data frame for a stream (PSH) - encoded in writer loop
    Data {
        stream_id: u32,
        data: Bytes,
    },
    /// FIN frame for a stream - encoded in writer loop
    Fin {
        stream_id: u32,
    },
    Flush {
        done: oneshot::Sender<()>,
    },
}

/// AnyTLS client session - manages multiplexed streams over a connection
///
/// Each session handles:
/// - Authentication with the server
/// - Protocol version negotiation
/// - Stream multiplexing (multiple logical streams over one connection)
/// - Frame-based communication
pub struct AnyTlsClientSession {
    state: Arc<ClientSessionState>,
    tasks: Vec<tokio::task::AbortHandle>,
}

struct StreamEntry {
    sender: mpsc::Sender<Bytes>,
    lifecycle: Arc<StreamLifecycle>,
}

struct ClientSessionState {
    /// Stream management
    streams: Mutex<HashMap<u32, StreamEntry>>,
    stream_id_counter: AtomicU32,

    /// Unified channel for all outgoing messages (control frames and data)
    /// Using a single channel ensures proper ordering of SYN/data frames
    outgoing_tx: mpsc::Sender<OutgoingMessage>,

    /// Session state
    is_closed: Arc<AtomicBool>,

    /// Padding configuration
    padding: SharedPadding,

    /// Protocol version negotiation
    peer_version: AtomicU8,

    open_deadline: Mutex<Option<tokio::time::Instant>>,
    deadline_changed: Notify,

    /// Padding state (client only) - true until stop packets sent
    send_padding: AtomicBool,
    /// Packet counter for padding
    pkt_counter: AtomicU32,

    /// Initial buffer for coalescing Settings + first SYN + first destination
    /// This ensures they are sent as a single TLS record to avoid fingerprinting.
    /// Once taken (by first open_stream), this is None and subsequent streams
    /// are sent normally through the channel.
    initial_buffer: std::sync::Mutex<Option<BytesMut>>,

    /// Notify to break reader/writer loops when session is dropped
    close_notify: CancellationToken,
}

struct StreamRegistration {
    state: Arc<ClientSessionState>,
    armed: bool,
}

impl Drop for StreamRegistration {
    fn drop(&mut self) {
        if self.armed {
            // Settings or SYN may already be consumed/queued. Never recycle a
            // transport whose cancelled open has an ambiguous wire boundary.
            self.state.close();
        }
    }
}

impl std::fmt::Debug for AnyTlsClientSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AnyTlsClientSession")
            .field("is_closed", &self.state.is_closed.load(Ordering::Relaxed))
            .field(
                "peer_version",
                &self.state.peer_version.load(Ordering::Relaxed),
            )
            .finish()
    }
}

impl Drop for AnyTlsClientSession {
    fn drop(&mut self) {
        self.state.close();
        for task in &self.tasks {
            task.abort();
        }
    }
}

pub(crate) fn validate_client_metadata(metadata: &str) -> io::Result<()> {
    // Settings are newline-separated key=value pairs in one u16-sized frame.
    const FIXED_LENGTH: usize = b"v=2\nclient=\npadding-md5=".len() + 32;
    if metadata.contains(['\n', '\r']) || metadata.len() > u16::MAX as usize - FIXED_LENGTH {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "AnyTLS client_metadata must fit a settings frame and contain no line breaks",
        ));
    }
    Ok(())
}

impl AnyTlsClientSession {
    #[cfg(test)]
    pub async fn new(
        transport: Box<dyn AsyncStream>,
        password: &str,
        padding: SharedPadding,
    ) -> io::Result<Arc<Self>> {
        Self::with_metadata(transport, password, padding, "").await
    }

    pub(crate) async fn with_metadata(
        transport: Box<dyn AsyncStream>,
        password: &str,
        padding: SharedPadding,
        client_metadata: &str,
    ) -> io::Result<Arc<Self>> {
        let (state, tasks) =
            ClientSessionState::new(transport, password, padding, client_metadata).await?;
        Ok(Arc::new(Self { state, tasks }))
    }

    pub async fn open_stream(
        self: &Arc<Self>,
        destination: NetLocation,
    ) -> io::Result<AnyTlsStream> {
        self.try_open_stream(destination)
            .await?
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotConnected, "Session is closed"))
    }

    /// Returns None only when closure is observed before this open queues any stream frames.
    pub(super) async fn try_open_stream(
        self: &Arc<Self>,
        destination: NetLocation,
    ) -> io::Result<Option<AnyTlsStream>> {
        self.state
            .try_open_stream(destination, Arc::clone(self))
            .await
    }

    pub(super) fn remove_stream(&self, stream_id: u32) {
        self.state.streams.lock().remove(&stream_id);
    }

    pub(super) fn is_reusable(&self) -> bool {
        !self.state.is_closed.load(Ordering::Relaxed)
            && self.state.stream_id_counter.load(Ordering::Relaxed) < u32::MAX
    }

    pub(super) fn close(&self) {
        self.state.close();
    }
}

impl ClientSessionState {
    fn close(&self) {
        self.is_closed.store(true, Ordering::Relaxed);
        self.close_notify.cancel();
        self.streams.lock().clear();
        *self.open_deadline.lock() = None;
    }

    /// Create a new client session on the given transport.
    ///
    /// This performs:
    /// 1. Send authentication frame (password_hash + padding)
    /// 2. Buffer client Settings frame (sent with first stream's SYN + destination)
    /// 3. Start reader/writer tasks
    ///
    /// The Settings frame is NOT sent immediately - it's buffered and will be
    /// sent together with the first stream's SYN and destination address as a
    /// single TLS record to avoid fingerprinting.
    ///
    /// Returns the session wrapped in Arc for shared ownership.
    pub async fn new(
        mut transport: Box<dyn AsyncStream>,
        password: &str,
        padding: SharedPadding,
        client_metadata: &str,
    ) -> io::Result<(Arc<Self>, Vec<tokio::task::AbortHandle>)> {
        validate_client_metadata(client_metadata)?;
        let hash_result = digest(&SHA256, password.as_bytes());
        let mut password_hash = [0u8; 32];
        password_hash.copy_from_slice(hash_result.as_ref());

        // Send authentication (this is packet 0, sent separately)
        let initial_padding = padding.read().clone();
        Self::send_auth(&mut transport, &password_hash, &initial_padding).await?;

        // Create unified channel for all outgoing messages
        let (outgoing_tx, outgoing_rx) = mpsc::channel(STREAM_CHANNEL_BUFFER);

        // Pre-encode Settings frame into initial buffer
        // This will be sent together with first SYN + destination as one TLS record
        let initial_buffer = Self::create_initial_buffer(&initial_padding, client_metadata)?;

        let session = Arc::new(Self {
            streams: Mutex::new(HashMap::new()),
            stream_id_counter: AtomicU32::new(0),
            outgoing_tx,
            is_closed: Arc::new(AtomicBool::new(false)),
            padding: Arc::clone(&padding),
            peer_version: AtomicU8::new(1), // Assume v1 until server confirms v2
            open_deadline: Mutex::new(None),
            deadline_changed: Notify::new(),
            send_padding: AtomicBool::new(true),
            pkt_counter: AtomicU32::new(0), // Start at 0, incremented before use
            initial_buffer: std::sync::Mutex::new(Some(initial_buffer)),
            close_notify: CancellationToken::new(),
        });

        // NOTE: Settings is NOT sent here - it's in initial_buffer and will be
        // sent with the first stream's SYN + destination

        // Spawn background tasks
        let (read_half, write_half) = tokio::io::split(transport);
        let tasks = Self::spawn_tasks(Arc::clone(&session), read_half, write_half, outgoing_rx);

        Ok((session, tasks))
    }

    /// Create initial buffer with Settings frame pre-encoded
    fn create_initial_buffer(
        padding: &PaddingFactory,
        client_metadata: &str,
    ) -> io::Result<BytesMut> {
        let mut settings = StringMap::new();
        settings.insert("v", "2");
        settings.insert("client", client_metadata);
        settings.insert("padding-md5", padding.md5());

        let settings_frame =
            Frame::with_data(Command::Settings, 0, Bytes::from(settings.to_bytes()));

        // Allocate buffer with room for Settings + SYN + typical destination
        let mut buffer = BytesMut::with_capacity(256);
        settings_frame.encode_into(&mut buffer)?;
        Ok(buffer)
    }

    /// Send authentication frame
    async fn send_auth(
        transport: &mut Box<dyn AsyncStream>,
        password_hash: &[u8; 32],
        padding: &PaddingFactory,
    ) -> io::Result<()> {
        // Authentication has one u16 length, unlike framed padding which can span records.
        let padding_sizes = padding.generate_record_payload_sizes(0);
        let padding_len = padding_sizes
            .first()
            .copied()
            .unwrap_or(0)
            .clamp(0, u16::MAX as i32) as u16;

        // Build auth frame: SHA256(password) + padding_len(u16) + padding
        let mut auth_frame = Vec::with_capacity(34 + padding_len as usize);
        auth_frame.extend_from_slice(password_hash);
        auth_frame.extend_from_slice(&padding_len.to_be_bytes());
        if padding_len > 0 {
            auth_frame.resize(34 + padding_len as usize, 0);
        }

        transport.write_all(&auth_frame).await?;
        transport.flush().await?;

        Ok(())
    }

    /// Send a control frame through the writer channel (zero-copy)
    async fn send_control_frame(
        &self,
        cmd: Command,
        stream_id: u32,
        data: Bytes,
    ) -> io::Result<()> {
        self.outgoing_tx
            .send(OutgoingMessage::Control {
                cmd,
                stream_id,
                data,
            })
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "Session writer closed"))
    }

    /// Send buffered frames (Settings + SYN + destination) as single message
    async fn send_buffered(&self, data: Bytes) -> io::Result<()> {
        self.outgoing_tx
            .send(OutgoingMessage::Buffered { data })
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "Session writer closed"))
    }

    /// Open a new stream to the given destination
    ///
    /// Takes `self: &Arc<Self>` to allow the stream to hold a reference
    /// to the session, keeping it alive for the stream's lifetime.
    ///
    /// For the FIRST stream opened on a session, Settings + SYN + destination
    /// are sent together as a single TLS record to avoid fingerprinting.
    /// Subsequent streams use normal frame-by-frame transmission.
    pub async fn try_open_stream(
        self: &Arc<Self>,
        destination: NetLocation,
        owner: Arc<AnyTlsClientSession>,
    ) -> io::Result<Option<AnyTlsStream>> {
        validate_destination(&destination)?;
        if self.is_closed.load(Ordering::Relaxed) {
            return Ok(None);
        }

        // Allocate stream ID (sequential starting from 1, matching Go implementation)
        // fetch_add returns old value, so +1 gives us 1, 2, 3, ...
        let stream_id = self
            .stream_id_counter
            .fetch_add(1, Ordering::Relaxed)
            .checked_add(1)
            .ok_or_else(|| {
                self.close();
                io::Error::other("AnyTLS stream IDs exhausted")
            })?;

        // Create stream channels
        let (data_tx, data_rx) = mpsc::channel(STREAM_CHANNEL_BUFFER);
        let lifecycle = Arc::new(StreamLifecycle::client(self.outgoing_tx.clone()));

        // Register stream
        {
            let mut streams = self.streams.lock();
            if self.is_closed.load(Ordering::Relaxed) {
                return Ok(None);
            }
            streams.insert(
                stream_id,
                StreamEntry {
                    sender: data_tx,
                    lifecycle: lifecycle.clone(),
                },
            );
        }
        let mut registration = StreamRegistration {
            state: Arc::clone(self),
            armed: true,
        };

        // Encode destination address
        let dest_data = write_location_to_vec(&destination)?;

        // Try to take the initial buffer (only first stream gets it)
        // If present, we send Settings + SYN + destination as single message
        let buffered_data = {
            let mut buf_guard = self.initial_buffer.lock().unwrap();
            if let Some(ref mut buf) = *buf_guard {
                // First stream - add SYN and destination to buffer
                // This creates: [Settings frame][SYN frame][PSH frame with destination]
                Frame::control(Command::Syn, stream_id).encode_into(buf)?;
                Frame::data(stream_id, Bytes::from(dest_data.clone())).encode_into(buf)?;

                // Take the buffer (subsequent streams won't have it)
                buf_guard.take().map(|b| b.freeze())
            } else {
                None
            }
        };

        if let Some(data) = buffered_data {
            // First stream: send buffered Settings + SYN + destination as one message
            // This ensures they go out as a single TLS record
            log::debug!(
                "AnyTLS client: sending buffered frames ({} bytes) for first stream {}",
                data.len(),
                stream_id
            );
            self.send_buffered(data).await?;
        } else {
            let Ok(permit) = self.outgoing_tx.reserve().await else {
                return Ok(None);
            };
            // Reservation is not admission; closure may occur while waiting for capacity.
            if self.is_closed.load(Ordering::Relaxed) {
                return Ok(None);
            }
            permit.send(OutgoingMessage::Control {
                cmd: Command::Syn,
                stream_id,
                data: Bytes::new(),
            });
            self.send_control_frame(Command::Psh, stream_id, Bytes::from(dest_data))
                .await?;
        }

        let stream = AnyTlsStream::with_keepalive(
            stream_id,
            data_rx,
            Arc::clone(&self.is_closed),
            owner,
            lifecycle,
        );
        registration.armed = false;

        Ok(Some(stream))
    }
}

pub(super) fn validate_destination(destination: &NetLocation) -> io::Result<()> {
    if destination
        .address()
        .hostname()
        .is_some_and(|host| host.len() > 255)
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "AnyTLS destination hostname exceeds 255 bytes",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests;
