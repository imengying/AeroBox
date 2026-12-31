//! TUIC v5 UDP session management, packet fragmentation/reassembly, unidirectional stream and datagram relays.

use std::net::{Ipv4Addr, Ipv6Addr};
use std::str;
use std::sync::Arc;
use std::time::Duration;

use bytes::BytesMut;
use dashmap::DashMap;
use futures::FutureExt;
use log::{debug, error};
use tokio::task::JoinSet;
use tokio::time::timeout;
use tokio_util::sync::CancellationToken;

use crate::address::{Address, NetLocation};
use crate::network::client_proxy_selector::ClientProxySelector;
use crate::network::resolver::Resolver;
use crate::network::routing::udp_relay::UdpRelay;
use crate::transport::udp_fragments::UdpFragments;
use crate::util::write_all;

use super::{
    COMMAND_TYPE_DISSOCIATE, COMMAND_TYPE_HEARTBEAT, COMMAND_TYPE_PACKET, IDLE_TIMEOUT,
    MAX_HEADER_LEN, pre_auth, serialize_address,
};

pub(super) type UdpSessionMap = Arc<UdpState>;

pub(super) struct UdpState {
    pub(super) sessions: DashMap<u16, Arc<UdpSession>>,
    pub(super) fragments: parking_lot::Mutex<UdpFragments<(u16, u16)>>,
    pub(super) slots: Arc<crate::runtime::resources::Budget>,
}

impl UdpState {
    pub(super) fn new() -> Self {
        Self {
            sessions: DashMap::new(),
            fragments: parking_lot::Mutex::new(UdpFragments::new()),
            slots: Arc::new(crate::runtime::resources::Budget::new(
                crate::runtime::resources::limits().max_udp_destinations,
            )),
        }
    }
}

pub(super) struct UdpSession {
    pub(super) send_socket: Arc<UdpRelay>,
    // Cancellation token for this session's background task
    pub(super) cancel_token: CancellationToken,
    pub(super) task: Option<tokio::task::AbortHandle>,
    pub(super) _permit: Option<crate::runtime::resources::BudgetPermit>,
}

impl Drop for UdpSession {
    fn drop(&mut self) {
        self.cancel_token.cancel();
        if let Some(task) = &self.task {
            task.abort();
        }
    }
}

impl UdpSession {
    fn start(
        assoc_id: u16,
        connection: quinn::Connection,
        client_socket: Arc<UdpRelay>,
        is_uni_stream: bool,
        parent_cancel_token: &CancellationToken,
        permit: crate::runtime::resources::BudgetPermit,
    ) -> Self {
        // Create a child token so this session is cancelled when the parent (connection) is cancelled
        let session_cancel_token = parent_cancel_token.child_token();

        let mut session = UdpSession {
            send_socket: client_socket.clone(),
            cancel_token: session_cancel_token.clone(),
            task: None,
            _permit: Some(permit),
        };

        session.task = Some(
            crate::runtime::network_tasks::spawn(async move {
                let result = if is_uni_stream {
                    run_udp_remote_to_local_stream_loop(
                        assoc_id,
                        connection,
                        client_socket,
                        session_cancel_token,
                    )
                    .await
                } else {
                    run_udp_remote_to_local_datagram_loop(
                        assoc_id,
                        connection,
                        client_socket,
                        session_cancel_token,
                    )
                    .await
                };
                if let Err(e) = result {
                    error!("UDP remote-to-local write loop ended with error: {e}");
                }
            })
            .abort_handle(),
        );

        session
    }
}

async fn run_udp_remote_to_local_stream_loop(
    assoc_id: u16,
    connection: quinn::Connection,
    socket: Arc<UdpRelay>,
    cancel_token: CancellationToken,
) -> std::io::Result<()> {
    let mut next_packet_id: u16 = 0;
    let mut loop_count: u8 = 0;

    loop {
        let (payload, src_addr) = tokio::select! {
            _ = cancel_token.cancelled() => return Ok(()),
            result = socket.recv() => result?,
        };
        let payload_len = payload.len();

        // Yield periodically to allow quinn's internal tasks to run (keepalives, ACKs, etc.)
        loop_count = loop_count.wrapping_add(1);
        if loop_count == 0 {
            tokio::task::yield_now().await;
        }

        let packet_id = next_packet_id;
        next_packet_id = next_packet_id.wrapping_add(1);

        let address_bytes = serialize_address(&src_addr);

        let mut frame = BytesMut::with_capacity(MAX_HEADER_LEN + payload_len);
        frame.extend_from_slice(&[5, COMMAND_TYPE_PACKET]);
        frame.extend_from_slice(&assoc_id.to_be_bytes());
        frame.extend_from_slice(&packet_id.to_be_bytes());
        frame.extend_from_slice(&[1, 0]);
        frame.extend_from_slice(&(payload_len as u16).to_be_bytes());
        frame.extend_from_slice(&address_bytes);
        frame.extend_from_slice(&payload);
        let mut send_stream = connection.open_uni().await?;
        write_all(&mut send_stream, &frame).await?;
        send_stream.finish()?;
    }
}

async fn run_udp_remote_to_local_datagram_loop(
    assoc_id: u16,
    connection: quinn::Connection,
    client_socket: Arc<UdpRelay>,
    cancel_token: CancellationToken,
) -> std::io::Result<()> {
    use bytes::BufMut;

    let max_datagram_size = connection
        .max_datagram_size()
        .ok_or_else(|| std::io::Error::other("datagram not supported by remote endpoint"))?;

    let mut next_packet_id: u16 = 0;
    let mut loop_count: u8 = 0;

    loop {
        let (payload, src_addr) = tokio::select! {
            _ = cancel_token.cancelled() => return Ok(()),
            result = client_socket.recv() => result?,
        };
        let payload_len = payload.len();

        // Yield periodically to allow quinn's internal tasks to run (keepalives, ACKs, etc.)
        loop_count = loop_count.wrapping_add(1);
        if loop_count == 0 {
            tokio::task::yield_now().await;
        }

        let packet_id = next_packet_id;
        next_packet_id = next_packet_id.wrapping_add(1);

        let address_bytes = serialize_address(&src_addr);
        let address_bytes_len = address_bytes.len();

        // Header format:
        // tuic_version (1 byte) + command_type (1 byte)
        // + assoc_id (2 bytes) + packet_id (2 bytes)
        // + frag_total (1 byte) + frag_id (1 byte)
        // + payload_size (2 bytes) + address_bytes
        let header_overhead = 1 + 1 + 2 + 2 + 1 + 1 + 2 + address_bytes_len;

        if header_overhead + payload_len <= max_datagram_size {
            let mut datagram = BytesMut::with_capacity(header_overhead + payload_len);
            datagram.put_u8(5); // tuic version
            datagram.put_u8(COMMAND_TYPE_PACKET); // command type
            datagram.extend_from_slice(&assoc_id.to_be_bytes());
            datagram.extend_from_slice(&packet_id.to_be_bytes());
            datagram.put_u8(1); // frag_total = 1
            datagram.put_u8(0); // frag_id = 0
            datagram.extend_from_slice(&(payload_len as u16).to_be_bytes());
            datagram.extend_from_slice(&address_bytes);
            datagram.extend_from_slice(&payload);

            connection
                .send_datagram(datagram.freeze())
                .map_err(|e| std::io::Error::other(format!("Failed to send datagram: {e}")))?;
        } else {
            // Calculate header sizes for first fragment and subsequent fragments.
            let first_overhead = header_overhead; // full address included in the first fragment
            let other_overhead = 1 + 1 + 2 + 2 + 1 + 1 + 2 + 1; // 0xff marker instead of full address
            if max_datagram_size <= first_overhead || max_datagram_size <= other_overhead {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "QUIC datagram cannot fit UDP header",
                ));
            }
            let first_capacity = max_datagram_size - first_overhead;
            let other_capacity = max_datagram_size - other_overhead;

            let remaining = payload_len.saturating_sub(first_capacity);
            let additional_fragments = remaining.div_ceil(other_capacity);
            let fragment_count = u8::try_from(1 + additional_fragments).map_err(|_| {
                std::io::Error::new(std::io::ErrorKind::InvalidData, "too many UDP fragments")
            })? as usize;

            let mut offset = 0;
            for fragment_id in 0..fragment_count {
                let (fragment_payload_len, header_size) = if fragment_id == 0 {
                    let len = std::cmp::min(first_capacity, payload_len);
                    (len, first_overhead)
                } else {
                    let len = std::cmp::min(other_capacity, payload_len - offset);
                    (len, other_overhead)
                };

                let mut datagram = BytesMut::with_capacity(header_size + fragment_payload_len);
                datagram.extend_from_slice(&[5, COMMAND_TYPE_PACKET]);
                datagram.extend_from_slice(&assoc_id.to_be_bytes());
                datagram.extend_from_slice(&packet_id.to_be_bytes());
                datagram.extend_from_slice(&[fragment_count as u8, fragment_id as u8]);
                datagram.extend_from_slice(&(fragment_payload_len as u16).to_be_bytes());
                if fragment_id == 0 {
                    datagram.extend_from_slice(&address_bytes);
                } else {
                    datagram.put_u8(0xff);
                }
                datagram.extend_from_slice(&payload[offset..offset + fragment_payload_len]);
                connection.send_datagram(datagram.freeze()).map_err(|e| {
                    std::io::Error::other(format!(
                        "Failed to send datagram fragment {fragment_id}: {e}"
                    ))
                })?;
                offset += fragment_payload_len;
            }
        }
    }
}
pub(super) async fn run_unidirectional_loop(
    connection: quinn::Connection,
    client_proxy_selector: Arc<ClientProxySelector>,
    resolver: Arc<dyn Resolver>,
    udp_session_map: UdpSessionMap,
    cancel_token: CancellationToken,
    pending_commands: Vec<pre_auth::UniReader>,
) -> std::io::Result<()> {
    let mut tasks = JoinSet::new();
    // Spawn a cleanup task for UDP sessions that terminates when connection closes
    let cleanup_session_map = udp_session_map.clone();
    let cleanup_cancel_token = cancel_token.clone();
    crate::runtime::network_tasks::spawn_in(&mut tasks, async move {
        let mut interval = tokio::time::interval(Duration::from_secs(1));
        loop {
            tokio::select! {
                _ = cleanup_cancel_token.cancelled() => {
                    break;
                }
                _ = interval.tick() => {
                    cleanup_session_map.fragments.lock().expire();
                    cleanup_session_map.sessions.retain(|assoc_id, session| {
                        if session.send_socket.idle_for() > IDLE_TIMEOUT {
                            // Cancel the session's background task before removing
                            session.cancel_token.cancel();
                            debug!("Removing inactive UDP session {assoc_id}");
                            false
                        } else {
                            true
                        }
                    });
                }
            }
        }
    });

    let mut pending_commands = pending_commands.into_iter();
    loop {
        let reader = if let Some(pending) = pending_commands.next() {
            pending
        } else {
            let accepted = tokio::select! {
                result = connection.accept_uni() => result,
                _ = tasks.join_next(), if !tasks.is_empty() => continue,
            };
            let recv_stream = match accepted {
                Ok(recv_stream) => recv_stream,
                Err(quinn::ConnectionError::ApplicationClosed(_)) => {
                    break;
                }
                Err(quinn::ConnectionError::ConnectionClosed(_)) => {
                    break;
                }
                Err(e) => {
                    return Err(std::io::Error::other(format!(
                        "failed to accept unidirectional stream: {e}"
                    )));
                }
            };

            pre_auth::read_uni_stream(recv_stream).boxed()
        };
        if crate::runtime::resources::limits()
            .max_streams_per_connection
            .is_some_and(|limit| tasks.len() > limit)
        {
            continue;
        }
        let Some(permit) = crate::runtime::resources::try_stream() else {
            continue;
        };
        let connection = connection.clone();
        let client_proxy_selector = client_proxy_selector.clone();
        let resolver = resolver.clone();
        let udp_session_map = udp_session_map.clone();
        let cancel_token = cancel_token.clone();
        crate::runtime::network_tasks::spawn_in(&mut tasks, async move {
            let _permit = permit;
            // Per TUIC protocol, each uni stream carries exactly ONE command.
            // The reference implementation (handle_stream.rs) handles one task per stream.
            match timeout(
                Duration::from_secs(30),
                process_uni_stream(
                    &connection,
                    client_proxy_selector,
                    resolver,
                    reader,
                    udp_session_map,
                    cancel_token,
                ),
            )
            .await
            .unwrap_or_else(|_| {
                Err(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "TUIC command timed out",
                ))
            }) {
                Ok(()) => {}
                Err(e) => {
                    // Per official TUIC reference (handle_stream.rs:70-78),
                    // uni stream errors close the connection
                    error!("Error processing uni stream, closing connection: {e}");
                    connection.close(0u32.into(), b"");
                }
            }
        });
    }
    Ok(())
}

/// Process a single uni stream command. Per TUIC protocol, each uni stream
/// carries exactly one command (PACKET or DISSOCIATE on server side).
async fn process_uni_stream(
    connection: &quinn::Connection,
    client_proxy_selector: Arc<ClientProxySelector>,
    resolver: Arc<dyn Resolver>,
    reader: pre_auth::UniReader,
    udp_session_map: UdpSessionMap,
    cancel_token: CancellationToken,
) -> std::io::Result<()> {
    let Some(command) = reader.await? else {
        return Ok(());
    };
    let pre_auth::UniCommand::Data(data) = command else {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "duplicate TUIC authentication",
        ));
    };
    let command_type = data[1];

    if command_type == COMMAND_TYPE_DISSOCIATE {
        let assoc_id = u16::from_be_bytes([data[2], data[3]]);
        // Remove and cancel the session's background task.
        // Per official TUIC Rust reference (handle_task.rs:154-165).
        if let Some((_, session)) = udp_session_map.sessions.remove(&assoc_id) {
            session.cancel_token.cancel();
        }
        // Session not found is normal - it may have already timed out or been closed
        return Ok(());
    }

    if command_type != COMMAND_TYPE_PACKET {
        return Err(std::io::Error::other(format!(
            "invalid uni stream command type: {command_type}"
        )));
    }

    let packet = parse_udp_packet(&data)?;

    process_udp_packet(
        connection,
        &client_proxy_selector,
        &resolver,
        &udp_session_map,
        packet,
        true,
        &cancel_token,
    )
    .await
}

#[inline]
pub(super) async fn process_udp_packet(
    connection: &quinn::Connection,
    client_proxy_selector: &Arc<ClientProxySelector>,
    resolver: &Arc<dyn Resolver>,
    udp_session_map: &UdpSessionMap,
    packet: UdpPacket<'_>,
    is_uni_stream: bool,
    cancel_token: &CancellationToken,
) -> std::io::Result<()> {
    let UdpPacket {
        assoc_id,
        packet_id,
        frag_total,
        frag_id,
        remote_location,
        payload_fragment,
    } = packet;
    let Some((remote_location, payload)) = udp_session_map.fragments.lock().push(
        (assoc_id, packet_id),
        frag_total,
        frag_id,
        remote_location,
        payload_fragment,
    )?
    else {
        return Ok(());
    };
    if crate::runtime::resources::limits()
        .max_udp_destinations
        .is_some_and(|limit| udp_session_map.sessions.len() >= limit)
        && !udp_session_map.sessions.contains_key(&assoc_id)
    {
        return Ok(());
    }

    let existing = udp_session_map
        .sessions
        .get(&assoc_id)
        .map(|entry| Arc::clone(entry.value()));
    let session = {
        match existing {
            Some(s) => s,
            None => {
                let permit = udp_session_map.slots.acquire(1).ok_or_else(|| {
                    std::io::Error::new(
                        std::io::ErrorKind::WouldBlock,
                        "TUIC UDP session limit reached",
                    )
                })?;
                let client_socket = UdpRelay::new(
                    client_proxy_selector.clone(),
                    resolver.clone(),
                    Some(connection.remote_address()),
                )?;

                let session = UdpSession::start(
                    assoc_id,
                    connection.clone(),
                    Arc::new(client_socket),
                    is_uni_stream,
                    cancel_token,
                    permit,
                );

                // it's possible that the session is already on the map since we last checked.
                // TODO: why is there no way to get a Ref<_> from an Entry<_>? see if we can
                // do better than converting into a RefMut<_> and then downgrading.
                match udp_session_map.sessions.entry(assoc_id) {
                    dashmap::mapref::entry::Entry::Occupied(entry) => entry.get().clone(),
                    dashmap::mapref::entry::Entry::Vacant(entry) => {
                        let session = Arc::new(session);
                        entry.insert(session.clone());
                        session
                    }
                }
            }
        }
    };

    if let Err(e) = session.send_socket.send_to(payload, remote_location) {
        error!("Failed to forward UDP payload for session {assoc_id}: {e}");
        udp_session_map
            .sessions
            .remove_if(&assoc_id, |_, current| Arc::ptr_eq(current, &session));
    }
    Ok(())
}

pub(super) struct UdpPacket<'a> {
    pub(super) assoc_id: u16,
    pub(super) packet_id: u16,
    pub(super) frag_total: u8,
    pub(super) frag_id: u8,
    pub(super) remote_location: Option<NetLocation>,
    pub(super) payload_fragment: &'a [u8],
}

pub(super) fn parse_udp_packet(data: &[u8]) -> std::io::Result<UdpPacket<'_>> {
    let data_len = data.len();
    if data_len < 11 {
        return Err(std::io::Error::other("decode UDP message: too short"));
    }

    let assoc_id = u16::from_be_bytes([data[2], data[3]]);
    let packet_id = u16::from_be_bytes([data[4], data[5]]);
    let frag_total = data[6];
    let frag_id = data[7];
    let payload_size = u16::from_be_bytes([data[8], data[9]]) as usize;

    let address_type = data[10];

    let (remote_location, offset) = match address_type {
        0xff => (None, 11),
        0x00 => {
            if data_len < 14 {
                return Err(std::io::Error::other(
                    "decode UDP message: hostname too short",
                ));
            }
            let address_len = data[11] as usize;
            if data_len < 12 + address_len + 2 + payload_size {
                return Err(std::io::Error::other(
                    "decode UDP message: truncated hostname",
                ));
            }
            let address_bytes = &data[12..12 + address_len];
            let address_str = str::from_utf8(address_bytes).map_err(|e| {
                std::io::Error::other(format!("decode UDP message: invalid UTF-8: {e}"))
            })?;
            // Although this is supposed to be a hostname, some clients will pass
            // ipv4 and ipv6 addresses as well, so parse it rather than directly
            // using Address:Hostname enum.
            let address = Address::from(address_str).map_err(|e| {
                std::io::Error::other(format!("decode UDP message: invalid address: {e}"))
            })?;
            let port = u16::from_be_bytes([data[12 + address_len], data[12 + address_len + 1]]);
            (Some(NetLocation::new(address, port)), 12 + address_len + 2)
        }
        0x01 => {
            if data_len < 17 + payload_size {
                return Err(std::io::Error::other("decode UDP message: IPv4 too short"));
            }
            let ipv4_addr = Ipv4Addr::new(data[11], data[12], data[13], data[14]);
            let port = u16::from_be_bytes([data[15], data[16]]);
            (Some(NetLocation::new(Address::Ipv4(ipv4_addr), port)), 17)
        }
        0x02 => {
            if data_len < 29 + payload_size {
                return Err(std::io::Error::other("decode UDP message: IPv6 too short"));
            }
            let ipv6_bytes: [u8; 16] = data[11..27].try_into().unwrap();
            let ipv6_addr = Ipv6Addr::from(ipv6_bytes);
            let port = u16::from_be_bytes([data[27], data[28]]);
            (Some(NetLocation::new(Address::Ipv6(ipv6_addr), port)), 29)
        }
        _ => {
            return Err(std::io::Error::other(format!(
                "decode UDP message: invalid address type: {address_type}"
            )));
        }
    };

    if frag_total == 0 || frag_id >= frag_total {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "invalid TUIC fragment index",
        ));
    }
    let payload_fragment = data.get(offset..offset + payload_size).ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "truncated TUIC UDP payload",
        )
    })?;

    Ok(UdpPacket {
        assoc_id,
        packet_id,
        frag_total,
        frag_id,
        remote_location,
        payload_fragment,
    })
}

pub(super) async fn run_datagram_loop(
    connection: quinn::Connection,
    client_proxy_selector: Arc<ClientProxySelector>,
    resolver: Arc<dyn Resolver>,
    udp_session_map: UdpSessionMap,
    cancel_token: CancellationToken,
) -> std::io::Result<()> {
    loop {
        let data = connection
            .read_datagram()
            .await
            .map_err(|err| std::io::Error::other(format!("failed to read datagram: {err}")))?;

        // Per official TUIC reference (handle_stream.rs:172-180), protocol errors close the connection
        if data.len() < 2 {
            return Err(std::io::Error::other("invalid message: too short"));
        }

        let tuic_version = data[0];
        if tuic_version != 5 {
            return Err(std::io::Error::other(format!(
                "unknown version: {tuic_version}"
            )));
        }

        let command_type = data[1];
        if command_type == COMMAND_TYPE_HEARTBEAT {
            continue;
        } else if command_type != COMMAND_TYPE_PACKET {
            return Err(std::io::Error::other(format!(
                "unknown command: {command_type}"
            )));
        }

        let packet = parse_udp_packet(&data)?;

        if let Err(e) = process_udp_packet(
            &connection,
            &client_proxy_selector,
            &resolver,
            &udp_session_map,
            packet,
            false,
            &cancel_token,
        )
        .await
        {
            error!("Failed to process datagram UDP packet: {e}");
        }
    }
}
