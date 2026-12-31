//! sing-quic Gecko: fragment long-header QUIC packets, then apply Salamander.
//!
//! A successful try_send accepts the entire datagram. The owned driver retains
//! any remaining fragments when the physical socket becomes temporarily full.
use std::{
    collections::{HashMap, VecDeque},
    future::{Future, poll_fn},
    io::{self, IoSliceMut},
    net::{IpAddr, SocketAddr},
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
    time::Duration,
};

use parking_lot::Mutex;
use quinn::{
    AsyncUdpSocket, UdpPoller,
    udp::{EcnCodepoint, RecvMeta, Transmit},
};
use rand::{Rng, RngExt};
use tokio::{
    sync::{Notify, futures::OwnedNotified},
    time::Instant,
};
use tokio_util::task::AbortOnDropHandle;

use super::salamander;
use crate::config::quic_client::Secret;

const HEADER: usize = 5;
const MAX_CHUNKS: usize = 8;
const MAX_DATAGRAM: usize = 65_507;
const MAX_WIRE_BATCH: usize = MAX_DATAGRAM + MAX_CHUNKS * (HEADER + 8);
const MAX_SEND_BATCHES: usize = 8;
const MAX_SEND_BYTES: usize = 256 * 1024;
const REASSEMBLY_TTL: Duration = Duration::from_secs(8);
const MAX_PER_SOURCE: usize = 8;
// This is a client endpoint, not a server accepting thousands of peers.
const MAX_REASSEMBLY: usize = 64;
const MAX_REASSEMBLY_BYTES: usize = 512 * 1024;
const MAX_READY: usize = 64;
const MAX_READY_BYTES: usize = 256 * 1024;

struct Batch {
    destination: SocketAddr,
    ecn: Option<EcnCodepoint>,
    src_ip: Option<IpAddr>,
    frames: VecDeque<Vec<u8>>,
}

#[derive(Default)]
struct SendState {
    batches: VecDeque<Batch>,
    bytes: usize,
    next_id: u8,
    error: Option<(io::ErrorKind, String)>,
}

impl SendState {
    fn check(&self) -> io::Result<()> {
        if let Some((kind, message)) = &self.error {
            return Err(io::Error::new(*kind, message.clone()));
        }
        if self.batches.len() >= MAX_SEND_BATCHES || self.bytes > MAX_SEND_BYTES - MAX_WIRE_BATCH {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        Ok(())
    }

    fn flush(&mut self, inner: &dyn AsyncUdpSocket) -> io::Result<()> {
        while let Some(batch) = self.batches.front_mut() {
            while let Some(frame) = batch.frames.front() {
                inner.try_send(&Transmit {
                    destination: batch.destination,
                    ecn: batch.ecn,
                    contents: frame,
                    segment_size: None,
                    src_ip: batch.src_ip,
                })?;
                self.bytes -= frame.len();
                batch.frames.pop_front();
            }
            self.batches.pop_front();
        }
        Ok(())
    }

    fn fail(&mut self, error: &io::Error) {
        self.batches.clear();
        self.bytes = 0;
        self.error = Some((error.kind(), error.to_string()));
    }
}

struct Entry {
    chunks: [Option<Vec<u8>>; MAX_CHUNKS],
    count: u8,
    received: u8,
    bytes: usize,
    deadline: Instant,
}

#[derive(Default)]
struct Reassembly {
    entries: HashMap<(SocketAddr, u8), Entry>,
    bytes: usize,
}

impl Reassembly {
    fn expire(&mut self, now: Instant) {
        self.entries.retain(|_, entry| {
            if entry.deadline > now {
                true
            } else {
                self.bytes -= entry.bytes;
                false
            }
        });
    }

    fn remove(&mut self, key: &(SocketAddr, u8)) -> Option<Entry> {
        let entry = self.entries.remove(key)?;
        self.bytes -= entry.bytes;
        Some(entry)
    }

    fn decode(&mut self, source: SocketAddr, data: &[u8], now: Instant) -> Option<Vec<u8>> {
        let first = *data.first()?;
        if first & 0x80 == 0 {
            return (data.len() <= MAX_DATAGRAM).then(|| data.to_vec());
        }
        if data.len() < HEADER {
            return None;
        }
        let index = data[2] >> 4;
        let count = data[2] & 15;
        if !(2..=8).contains(&count) || index >= count {
            return None;
        }
        let padding = u16::from_be_bytes([data[3], data[4]]) as usize;
        let payload = data.get(HEADER + padding..)?;
        let key = (source, data[1]);
        self.expire(now);
        if !self.entries.contains_key(&key) {
            if self
                .entries
                .keys()
                .filter(|(addr, _)| *addr == source)
                .count()
                >= MAX_PER_SOURCE
            {
                return None;
            }
            if self.entries.len() >= MAX_REASSEMBLY {
                let oldest = *self
                    .entries
                    .iter()
                    .min_by_key(|(_, entry)| entry.deadline)?
                    .0;
                self.remove(&oldest);
            }
            self.entries.insert(
                key,
                Entry {
                    chunks: std::array::from_fn(|_| None),
                    count,
                    received: 0,
                    bytes: 0,
                    deadline: now + REASSEMBLY_TTL,
                },
            );
        }
        let entry = self.entries.get_mut(&key)?;
        if entry.count != count || entry.chunks[index as usize].is_some() {
            return None;
        }
        if entry.bytes + payload.len() > MAX_DATAGRAM
            || self.bytes + payload.len() > MAX_REASSEMBLY_BYTES
        {
            self.remove(&key);
            return None;
        }
        entry.bytes += payload.len();
        self.bytes += payload.len();
        entry.chunks[index as usize] = Some(payload.to_vec());
        entry.received += 1;
        if entry.received != count {
            return None;
        }
        let entry = self.remove(&key)?;
        let mut packet = Vec::with_capacity(entry.bytes);
        for chunk in entry.chunks.into_iter().take(count as usize).flatten() {
            packet.extend_from_slice(&chunk);
        }
        (!packet.is_empty()).then_some(packet)
    }
}

struct Receive {
    scratch: Vec<u8>,
    reassembly: Reassembly,
    ready: VecDeque<(RecvMeta, Vec<u8>)>,
    ready_bytes: usize,
}

impl Receive {
    fn new() -> Self {
        Self {
            // One Linux UDP GRO aggregate fits within 64 KiB, irrespective of
            // Quinn's negotiated per-packet receive buffer size.
            scratch: vec![0; 65_536],
            reassembly: Reassembly::default(),
            ready: VecDeque::new(),
            ready_bytes: 0,
        }
    }

    fn decode(&mut self, password: &str, meta: RecvMeta) {
        let stride = if meta.stride == 0 {
            meta.len
        } else {
            meta.stride
        };
        if stride == 0 || meta.len > self.scratch.len() {
            return;
        }
        let now = Instant::now();
        for segment in self.scratch[..meta.len].chunks_mut(stride) {
            let Some(length) = salamander::decode(password, segment) else {
                continue;
            };
            let Some(packet) = self.reassembly.decode(meta.addr, &segment[..length], now) else {
                continue;
            };
            if self.ready.len() >= MAX_READY || self.ready_bytes + packet.len() > MAX_READY_BYTES {
                continue;
            }
            let len = packet.len();
            self.ready_bytes += len;
            self.ready.push_back((
                RecvMeta {
                    len,
                    stride: len,
                    ..meta
                },
                packet,
            ));
        }
    }

    fn drain(&mut self, bufs: &mut [IoSliceMut<'_>], meta: &mut [RecvMeta]) -> usize {
        let mut count = 0;
        while count < bufs.len().min(meta.len()) {
            let Some((info, packet)) = self.ready.pop_front() else {
                break;
            };
            self.ready_bytes -= packet.len();
            if packet.len() > bufs[count].len() {
                // Preserve UDP datagram boundaries: an oversized packet is
                // discarded whole, never handed to Quinn as a truncated packet.
                continue;
            }
            bufs[count][..packet.len()].copy_from_slice(&packet);
            meta[count] = info;
            count += 1;
        }
        count
    }
}

struct Driver {
    inner: Arc<dyn AsyncUdpSocket>,
    send: Mutex<SendState>,
    receive: Mutex<Receive>,
    queued: Notify,
    writable: Arc<Notify>,
}

impl Driver {
    async fn run(self: Arc<Self>) {
        let mut poller = self.inner.clone().create_io_poller();
        let mut expiry = tokio::time::interval(REASSEMBLY_TTL / 2);
        expiry.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            let notified = self.queued.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            let pending = !self.send.lock().batches.is_empty();
            tokio::select! {
                _ = expiry.tick() => self.receive.lock().reassembly.expire(Instant::now()),
                _ = &mut notified, if !pending => {},
                result = poll_fn(|cx| poller.as_mut().poll_writable(cx)), if pending => {
                    let mut state = self.send.lock();
                    let result = result.and_then(|()| state.flush(self.inner.as_ref()));
                    if let Err(error) = result
                        && error.kind() != io::ErrorKind::WouldBlock
                    {
                        state.fail(&error);
                        self.writable.notify_waiters();
                        return;
                    }
                    self.writable.notify_waiters();
                }
            }
        }
    }
}

pub(crate) struct Gecko {
    driver: Arc<Driver>,
    password: Secret,
    min: u16,
    max: u16,
    // The task owns Driver, not Gecko: retiring a hopped socket aborts its
    // pending sends and expiry timer instead of creating an Arc cycle.
    _task: AbortOnDropHandle<()>,
}

impl std::fmt::Debug for Gecko {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Gecko")
            .field("min", &self.min)
            .field("max", &self.max)
            .finish_non_exhaustive()
    }
}

impl Gecko {
    pub(crate) fn wrap(
        inner: Arc<dyn AsyncUdpSocket>,
        password: Secret,
        min: u16,
        max: u16,
    ) -> io::Result<Arc<dyn AsyncUdpSocket>> {
        if min == 0 || min > max || max > 2048 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid Gecko packet size range",
            ));
        }
        let driver = Arc::new(Driver {
            inner,
            send: Mutex::new(SendState::default()),
            receive: Mutex::new(Receive::new()),
            queued: Notify::new(),
            writable: Arc::new(Notify::new()),
        });
        let task =
            AbortOnDropHandle::new(crate::runtime::network_tasks::spawn(driver.clone().run()));
        Ok(Arc::new(Self {
            driver,
            password,
            min,
            max,
            _task: task,
        }))
    }

    fn frames(&self, data: &[u8], id: u8) -> VecDeque<Vec<u8>> {
        if data[0] & 0x80 == 0 {
            return VecDeque::from([salamander::encode(&self.password.0, data)]);
        }
        let mut rng = rand::rng();
        let count = rng.random_range(2..=MAX_CHUNKS);
        let chunk_size = data.len() / count;
        (0..count)
            .map(|index| {
                let end = if index + 1 == count {
                    data.len()
                } else {
                    (index + 1) * chunk_size
                };
                let chunk = &data[index * chunk_size..end];
                let base = 8 + HEADER + chunk.len();
                let lo = base.max(self.min as usize);
                // The official upper bound is a padding target. A fragment whose
                // payload is already larger remains valid and gets no padding.
                let padding = if lo > self.max as usize {
                    0
                } else {
                    rng.random_range(lo..=self.max as usize) - base
                };
                let mut frame = vec![0; HEADER + padding + chunk.len()];
                frame[0] = 0x80;
                frame[1] = id;
                frame[2] = ((index as u8) << 4) | count as u8;
                frame[3..5].copy_from_slice(&(padding as u16).to_be_bytes());
                rng.fill_bytes(&mut frame[HEADER..HEADER + padding]);
                frame[HEADER + padding..].copy_from_slice(chunk);
                salamander::encode(&self.password.0, &frame)
            })
            .collect()
    }
}

impl AsyncUdpSocket for Gecko {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(GeckoPoller {
            socket: self,
            notified: None,
        })
    }

    fn try_send(&self, transmit: &Transmit<'_>) -> io::Result<()> {
        if transmit
            .segment_size
            .is_some_and(|size| size < transmit.contents.len())
            || transmit.contents.len() > MAX_DATAGRAM
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Gecko requires one UDP datagram per transmit",
            ));
        }
        if transmit.contents.is_empty() {
            return Ok(());
        }
        let mut send = self.driver.send.lock();
        send.check()?;
        // Short-header traffic does not use message IDs. Keeping its counter
        // unchanged avoids prematurely reusing an in-flight handshake's ID.
        if transmit.contents[0] & 0x80 != 0 {
            send.next_id = send.next_id.wrapping_add(1);
        }
        let frames = self.frames(transmit.contents, send.next_id);
        send.bytes += frames.iter().map(Vec::len).sum::<usize>();
        send.batches.push_back(Batch {
            destination: transmit.destination,
            ecn: transmit.ecn,
            src_ip: transmit.src_ip,
            frames,
        });
        if let Err(error) = send.flush(self.driver.inner.as_ref()) {
            if error.kind() != io::ErrorKind::WouldBlock {
                send.fail(&error);
                self.driver.writable.notify_waiters();
                return Err(error);
            }
            self.driver.queued.notify_one();
        }
        Ok(())
    }

    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let mut receive = self.driver.receive.lock();
        for _ in 0..32 {
            let count = receive.drain(bufs, meta);
            if count > 0 {
                return Poll::Ready(Ok(count));
            }
            let mut incoming = [RecvMeta::default()];
            let count = std::task::ready!(self.driver.inner.poll_recv(
                cx,
                &mut [IoSliceMut::new(&mut receive.scratch)],
                &mut incoming
            ))?;
            if count > 0 {
                receive.decode(&self.password.0, incoming[0]);
            }
        }
        cx.waker().wake_by_ref();
        Poll::Pending
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.driver.inner.local_addr()
    }
    fn max_transmit_segments(&self) -> usize {
        1
    }
    fn max_receive_segments(&self) -> usize {
        1
    }
    fn may_fragment(&self) -> bool {
        self.driver.inner.may_fragment()
    }
}

struct GeckoPoller {
    socket: Arc<Gecko>,
    notified: Option<Pin<Box<OwnedNotified>>>,
}

impl std::fmt::Debug for GeckoPoller {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GeckoPoller").finish_non_exhaustive()
    }
}

impl UdpPoller for GeckoPoller {
    fn poll_writable(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        loop {
            let notified = this.notified.get_or_insert_with(|| {
                Box::pin(this.socket.driver.writable.clone().notified_owned())
            });
            notified.as_mut().enable();
            match this.socket.driver.send.lock().check() {
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
                result => {
                    this.notified = None;
                    return Poll::Ready(result);
                }
            }
            std::task::ready!(notified.as_mut().poll(cx));
            this.notified = None;
        }
    }
}

#[cfg(test)]
#[path = "gecko_tests.rs"]
mod tests;
