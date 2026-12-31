mod message;
mod stream;

use aerobox_primitives::aead::{AES_128_GCM, Aad, BoundKey, OpeningKey, SealingKey, UnboundKey};
use bytes::BytesMut;
use digest::XofReader;
use log::warn;
use tokio::io::ReadBuf;

use super::nonce::{SingleUseNonce, VmessNonceSequence};
use super::typed::VmessReader;

use crate::transport::async_stream::AsyncStream;
use crate::util::allocate_vec;

// this should be the same as vmess_handler.rs TAG_LEN.
const HEADER_TAG_LEN: usize = 16;
const ENCRYPTION_TAG_LEN: usize = 16;
const MAX_PADDING_LEN: usize = 64;

// Use 8192 + tag (8208) so plaintext chunk is 8192 bytes, matching Xray-core.
// (Previously was 2^14 - 1 = 16383 due to quantumult bug workaround)
// Reducing the size fixed a hanging issue with sing-box client on mobile
const MAX_ENCRYPTED_WRITE_DATA_SIZE: usize = 8192 + ENCRYPTION_TAG_LEN;

// although the dev docs say that the max data segment is 2^14, seems like
// some clients (like surge pre-aead) send up to 65535 bytes in a packet.
// we need to be able to handle this much data, even if we always write
// at most MAX_ENCRYPTED_WRITE_DATA_SIZE in a packet.
const MAX_ENCRYPTED_READ_DATA_SIZE: usize = u16::MAX as usize;

struct LengthMask {
    reader: VmessReader,
    mask: [u8; 2],
    enable_padding: bool,
}

impl LengthMask {
    fn new(reader: VmessReader, enable_padding: bool) -> Self {
        Self {
            reader,
            mask: [0u8; 2],
            enable_padding,
        }
    }

    fn next_u16(&mut self) -> u16 {
        self.reader.read(&mut self.mask);
        ((self.mask[0] as u16) << 8) | (self.mask[1] as u16)
    }

    fn next_values(&mut self) -> (usize, u16) {
        // returns the next padding and length mask
        let padding = if self.enable_padding {
            (self.next_u16() % (MAX_PADDING_LEN as u16)) as usize
        } else {
            0
        };

        (padding, self.next_u16())
    }
}

enum ShutdownState {
    WriteRemainingData,
    WriteEmptyPacket,
    PollShutdown,
}

pub struct VmessStream {
    stream: Box<dyn AsyncStream>,
    is_udp: bool,

    read_header_state: ReadHeaderState,
    read_header_info: Option<ReadHeaderInfo>,

    opening_key: Option<OpeningKey<VmessNonceSequence>>,
    sealing_key: Option<SealingKey<VmessNonceSequence>>,
    tag_len: usize,
    raw_body: bool,
    read_length_mask: Option<LengthMask>,
    write_length_mask: Option<LengthMask>,
    read_length_key: Option<OpeningKey<VmessNonceSequence>>,
    write_length_key: Option<SealingKey<VmessNonceSequence>>,

    unprocessed_buf: Box<[u8]>,
    unprocessed_start_offset: usize,
    unprocessed_end_offset: usize,
    unprocessed_pending_len: Option<(usize, usize)>,

    processed_buf: Box<[u8]>,
    processed_start_offset: usize,
    processed_end_offset: usize,
    processed_empty_message: bool,

    write_cache: Box<[u8]>,
    write_cache_size: usize,

    write_packet: Box<[u8]>,
    write_packet_start_offset: usize,
    write_packet_end_offset: usize,

    // Response header bytes to write on first poll_write (server mode).
    pending_prefix_write: Option<BytesMut>,

    shutdown_state: ShutdownState,
    is_eof: bool,
    read_failure: Option<(std::io::ErrorKind, String)>,
}

enum DecryptState {
    NeedData,
    BufferFull,
    Success,
    ReceivedEof,
}

// Expected VMess header response, when we're a client.
pub struct ReadHeaderInfo {
    pub response_header_key: [u8; 16],
    pub response_header_iv: [u8; 16],
    pub response_authentication_v: u8,
}

#[derive(PartialEq, Eq, Debug)]
enum ReadHeaderState {
    ReadAeadLength,
    ReadAeadContent(usize),
    Done,
}

fn check_header_response(
    response_header_bytes: &[u8],
    response_authentication_v: u8,
) -> std::io::Result<()> {
    if response_header_bytes[0] != response_authentication_v {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!(
                "Invalid response auth value, expected {}, got {}",
                response_authentication_v, response_header_bytes[0]
            ),
        ));
    }

    // ignore the option byte at response_header_bytes[1], since we don't do reuse of tcp
    // connections.
    if (response_header_bytes[2] & 0x01) == 0x01 {
        warn!("Ignoring unsupported server dynamic port instructions.");
    }
    Ok(())
}

impl VmessStream {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        stream: Box<dyn AsyncStream>,
        is_udp: bool,
        encryption_keys: Option<(
            OpeningKey<VmessNonceSequence>,
            SealingKey<VmessNonceSequence>,
        )>,
        read_length_shake_reader: Option<VmessReader>,
        write_length_shake_reader: Option<VmessReader>,
        enable_global_padding: bool,
        prefix_write_bytes: Option<BytesMut>,
        read_header_info: Option<ReadHeaderInfo>,
    ) -> Self {
        let (tag_len, opening_key, sealing_key) = match encryption_keys {
            Some((opening_key, sealing_key)) => {
                (ENCRYPTION_TAG_LEN, Some(opening_key), Some(sealing_key))
            }
            None => (0, None, None),
        };

        let max_unencrypted_read_data_size = MAX_ENCRYPTED_READ_DATA_SIZE - tag_len;
        let max_unencrypted_write_data_size = MAX_ENCRYPTED_WRITE_DATA_SIZE - tag_len;

        const MAX_READ_PACKET_SIZE: usize = MAX_ENCRYPTED_READ_DATA_SIZE + 18;
        let unprocessed_buf = allocate_vec(MAX_READ_PACKET_SIZE).into_boxed_slice();
        let processed_buf = allocate_vec(max_unencrypted_read_data_size).into_boxed_slice();

        let (write_cache, write_packet) = if !is_udp {
            let write_cache = allocate_vec(max_unencrypted_write_data_size).into_boxed_slice();
            const MAX_WRITE_PACKET_SIZE: usize = MAX_ENCRYPTED_WRITE_DATA_SIZE + 18;
            // we need to be able to send a full packet, and the prefix (response) data all
            // at once. the response is relatively small, check vmess_handler.
            let write_packet = allocate_vec(MAX_WRITE_PACKET_SIZE + 40).into_boxed_slice();

            (write_cache, write_packet)
        } else {
            // write_message can be called with a full UDP message, which we need to handle,
            // i.e. packetize into multiple packets and store in write_packet.
            let write_cache = allocate_vec(65535).into_boxed_slice();

            let write_packet_size = 65535
                + (65535usize.div_ceil(max_unencrypted_write_data_size)
                    * (MAX_PADDING_LEN * ENCRYPTION_TAG_LEN));
            let write_packet = allocate_vec(write_packet_size + 40).into_boxed_slice();

            (write_cache, write_packet)
        };

        let read_header_state = match read_header_info {
            Some(_) => ReadHeaderState::ReadAeadLength,
            None => ReadHeaderState::Done,
        };

        Self {
            stream,
            is_udp,
            read_header_state,
            read_header_info,
            opening_key,
            sealing_key,
            tag_len,
            raw_body: false,
            read_length_key: None,
            write_length_key: None,
            read_length_mask: read_length_shake_reader
                .map(|reader| LengthMask::new(reader, enable_global_padding)),
            write_length_mask: write_length_shake_reader
                .map(|reader| LengthMask::new(reader, enable_global_padding)),
            unprocessed_buf,
            unprocessed_start_offset: 0,
            unprocessed_end_offset: 0,
            unprocessed_pending_len: None,
            processed_buf,
            processed_start_offset: 0,
            processed_end_offset: 0,
            processed_empty_message: false,
            write_cache,
            write_cache_size: 0,
            write_packet,
            write_packet_start_offset: 0,
            write_packet_end_offset: 0,
            // previously we wrote it to the write packet directly, but wrapping streams
            // such as TLS can set need_initial_flush to true, causing it to be sent independently.
            pending_prefix_write: prefix_write_bytes,
            shutdown_state: ShutdownState::WriteRemainingData,
            is_eof: false,
            read_failure: None,
        }
    }

    pub fn feed_initial_read_data(&mut self, data: &[u8]) -> std::io::Result<()> {
        self.check_read_failure()?;
        let result = self.feed_initial_read_data_inner(data);
        if let Err(error) = &result {
            self.poison_read(error);
        }
        result
    }

    fn check_read_failure(&self) -> std::io::Result<()> {
        match &self.read_failure {
            Some((kind, message)) => Err(std::io::Error::new(*kind, message.clone())),
            None => Ok(()),
        }
    }

    fn poison_read(&mut self, error: &std::io::Error) {
        // A caller may retry a datagram with a larger destination buffer. All
        // other read failures are terminal: cipher state and in-place header
        // decoding cannot safely be replayed after an authentication failure.
        if error.kind() != std::io::ErrorKind::InvalidInput && self.read_failure.is_none() {
            self.read_failure = Some((error.kind(), error.to_string()));
            self.processed_start_offset = 0;
            self.processed_end_offset = 0;
            self.processed_empty_message = false;
            self.unprocessed_start_offset = 0;
            self.unprocessed_end_offset = 0;
            self.unprocessed_pending_len = None;
        }
    }

    fn feed_initial_read_data_inner(&mut self, data: &[u8]) -> std::io::Result<()> {
        assert!(self.unprocessed_end_offset == 0);

        if data.len() > self.unprocessed_buf.len() {
            return Err(std::io::Error::other(
                "feed_initial_read_data called with too much data",
            ));
        }

        self.unprocessed_buf[0..data.len()].copy_from_slice(data);
        self.unprocessed_end_offset = data.len();

        if self.read_header_state != ReadHeaderState::Done {
            self.process_read_header()?;
            if self.read_header_state != ReadHeaderState::Done {
                return Ok(());
            }
        }

        loop {
            match self.try_decrypt()? {
                DecryptState::NeedData => {
                    break;
                }
                DecryptState::ReceivedEof => {
                    self.is_eof = true;
                    break;
                }
                DecryptState::BufferFull => {
                    break;
                }
                DecryptState::Success => {
                    if self.is_udp {
                        break;
                    }
                }
            }
        }

        Ok(())
    }

    fn process_read_header(&mut self) -> std::io::Result<()> {
        match self.read_header_state {
            ReadHeaderState::ReadAeadLength => self.process_read_header_aead_length(),
            ReadHeaderState::ReadAeadContent(content_len) => {
                self.process_read_header_aead_content(content_len)
            }
            ReadHeaderState::Done => {
                panic!("process_read_header called with Done state");
            }
        }
    }

    pub(super) fn with_raw_body(mut self, raw: bool) -> Self {
        self.raw_body = raw;
        self
    }

    fn process_read_header_aead_length(&mut self) -> std::io::Result<()> {
        if self.unprocessed_end_offset - self.unprocessed_start_offset < 2 + HEADER_TAG_LEN {
            return Ok(());
        }

        let encrypted_response_header_length = &mut self.unprocessed_buf
            [self.unprocessed_start_offset..self.unprocessed_start_offset + 2 + HEADER_TAG_LEN];

        let ReadHeaderInfo {
            response_header_key,
            response_header_iv,
            ..
        } = self.read_header_info.as_ref().unwrap();

        let response_header_length_aead_key =
            super::sha2::kdf(&response_header_key[..], &[b"AEAD Resp Header Len Key"]);
        let response_header_length_nonce =
            super::sha2::kdf(&response_header_iv[..], &[b"AEAD Resp Header Len IV"]);

        let unbound_key =
            UnboundKey::new(&AES_128_GCM, &response_header_length_aead_key[0..16]).unwrap();
        let mut opening_key = OpeningKey::new(
            unbound_key,
            SingleUseNonce::new(&response_header_length_nonce[0..12]),
        );

        if opening_key
            .open_in_place(Aad::empty(), encrypted_response_header_length)
            .is_err()
        {
            return Err(std::io::Error::other(
                "failed to open encrypted response header length",
            ));
        }

        let response_header_length =
            u16::from_be_bytes(encrypted_response_header_length[0..2].try_into().unwrap()) as usize;

        if !(4..=259).contains(&response_header_length) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "invalid VMess response header length",
            ));
        }
        self.read_header_state = ReadHeaderState::ReadAeadContent(response_header_length);
        self.unprocessed_start_offset += 2 + HEADER_TAG_LEN;
        if self.unprocessed_start_offset == self.unprocessed_end_offset {
            self.unprocessed_start_offset = 0;
            self.unprocessed_end_offset = 0;
        }

        self.process_read_header_aead_content(response_header_length)
    }

    fn process_read_header_aead_content(&mut self, content_len: usize) -> std::io::Result<()> {
        if self.unprocessed_end_offset - self.unprocessed_start_offset
            < content_len + HEADER_TAG_LEN
        {
            return Ok(());
        }

        let encrypted_response_header = &mut self.unprocessed_buf[self.unprocessed_start_offset
            ..self.unprocessed_start_offset + content_len + HEADER_TAG_LEN];

        let ReadHeaderInfo {
            response_header_key,
            response_header_iv,
            ..
        } = self.read_header_info.as_ref().unwrap();

        let response_header_aead_key =
            super::sha2::kdf(&response_header_key[..], &[b"AEAD Resp Header Key"]);
        let response_header_nonce =
            super::sha2::kdf(&response_header_iv[..], &[b"AEAD Resp Header IV"]);
        let unbound_key = UnboundKey::new(&AES_128_GCM, &response_header_aead_key[0..16]).unwrap();
        let mut opening_key = OpeningKey::new(
            unbound_key,
            SingleUseNonce::new(&response_header_nonce[0..12]),
        );

        if opening_key
            .open_in_place(Aad::empty(), encrypted_response_header)
            .is_err()
        {
            return Err(std::io::Error::other(
                "failed to open encrypted response header",
            ));
        }

        if content_len < 4 || usize::from(encrypted_response_header[3]) + 4 != content_len {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "invalid VMess response header length",
            ));
        }
        let command_len = encrypted_response_header[3];
        if command_len > 0 {
            warn!("Ignoring unused command bytes from AEAD block");
        }

        self.read_header_state = ReadHeaderState::Done;
        self.unprocessed_start_offset += content_len + HEADER_TAG_LEN;
        if self.unprocessed_start_offset == self.unprocessed_end_offset {
            self.unprocessed_start_offset = 0;
            self.unprocessed_end_offset = 0;
        }

        let ReadHeaderInfo {
            response_authentication_v,
            ..
        } = self.read_header_info.take().unwrap();

        check_header_response(encrypted_response_header, response_authentication_v)
    }

    pub(super) fn with_authenticated_length(
        mut self,
        enabled: bool,
        chacha: bool,
        request_key: &[u8],
        request_iv: &[u8],
    ) -> Self {
        if !enabled {
            return self;
        }
        let derived = super::sha2::kdf(request_key, &[b"auth_len"]);
        let (algorithm, key) = if chacha {
            (
                &aerobox_primitives::aead::CHACHA20_POLY1305,
                super::md5::create_chacha_key(&derived[..16]).to_vec(),
            )
        } else {
            (&AES_128_GCM, derived[..16].to_vec())
        };
        self.read_length_key = Some(OpeningKey::new(
            UnboundKey::new(algorithm, &key).unwrap(),
            VmessNonceSequence::new(request_iv),
        ));
        self.write_length_key = Some(SealingKey::new(
            UnboundKey::new(algorithm, &key).unwrap(),
            VmessNonceSequence::new(request_iv),
        ));
        self
    }

    fn try_decrypt(&mut self) -> std::io::Result<DecryptState> {
        let available_len = self.unprocessed_end_offset - self.unprocessed_start_offset;

        if self.raw_body {
            if available_len == 0 {
                return Ok(DecryptState::NeedData);
            }
            let count = available_len.min(self.processed_buf.len() - self.processed_end_offset);
            if count == 0 {
                return Ok(DecryptState::BufferFull);
            }
            self.processed_buf[self.processed_end_offset..self.processed_end_offset + count]
                .copy_from_slice(
                    &self.unprocessed_buf
                        [self.unprocessed_start_offset..self.unprocessed_start_offset + count],
                );
            self.processed_end_offset += count;
            self.unprocessed_start_offset += count;
            if self.unprocessed_start_offset == self.unprocessed_end_offset {
                self.unprocessed_start_offset = 0;
                self.unprocessed_end_offset = 0;
            }
            return Ok(DecryptState::Success);
        }

        let (padding_len, data_len) = match self.unprocessed_pending_len {
            None => {
                let header_len = if self.read_length_key.is_some() {
                    18
                } else {
                    2
                };
                if available_len < header_len {
                    return Ok(DecryptState::NeedData);
                }

                let length_bytes = &mut self.unprocessed_buf
                    [self.unprocessed_start_offset..self.unprocessed_start_offset + header_len];

                if let Some(key) = &mut self.read_length_key {
                    key.open_in_place(Aad::empty(), length_bytes).map_err(|_| {
                        std::io::Error::new(
                            std::io::ErrorKind::InvalidData,
                            "VMess length authentication failed",
                        )
                    })?;
                }

                let mut data_len = ((length_bytes[0] as u16) << 8) | (length_bytes[1] as u16);

                let padding_len = match self.read_length_mask {
                    Some(ref mut mask) => {
                        let (padding_len, length_mask) = if self.read_length_key.is_some() {
                            (
                                if mask.enable_padding {
                                    (mask.next_u16() % 64) as usize
                                } else {
                                    0
                                },
                                0,
                            )
                        } else {
                            mask.next_values()
                        };
                        data_len ^= length_mask;
                        padding_len
                    }
                    None => 0,
                };

                let data_len = if self.read_length_key.is_some() {
                    data_len.wrapping_add(16)
                } else {
                    data_len
                } as usize;

                if data_len > MAX_ENCRYPTED_READ_DATA_SIZE {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        format!("encrypted data length larger than {MAX_ENCRYPTED_READ_DATA_SIZE}"),
                    ));
                }

                if data_len < padding_len {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "padding exceeds VMess chunk length",
                    ));
                }
                if self.tag_len > 0 && (data_len - padding_len) < self.tag_len {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        format!(
                            "data length ({}) is smaller than tag length ({})",
                            data_len, self.tag_len
                        ),
                    ));
                }

                self.unprocessed_start_offset += header_len;

                if available_len - header_len < data_len {
                    self.unprocessed_pending_len = Some((padding_len, data_len));
                    if self.unprocessed_start_offset == self.unprocessed_end_offset {
                        self.unprocessed_start_offset = 0;
                        self.unprocessed_end_offset = 0;
                    }
                    return Ok(DecryptState::NeedData);
                }

                let processed_data_len = data_len - padding_len - self.tag_len;
                if self.processed_end_offset + processed_data_len > self.processed_buf.len() {
                    self.unprocessed_pending_len = Some((padding_len, data_len));
                    if self.unprocessed_start_offset == self.unprocessed_end_offset {
                        self.unprocessed_start_offset = 0;
                        self.unprocessed_end_offset = 0;
                    }
                    return Ok(DecryptState::BufferFull);
                }

                (padding_len, data_len)
            }

            Some((padding_len, data_len)) => {
                if available_len < data_len {
                    return Ok(DecryptState::NeedData);
                }

                let processed_data_len = data_len - padding_len - self.tag_len;
                if self.processed_end_offset + processed_data_len > self.processed_buf.len() {
                    return Ok(DecryptState::BufferFull);
                }

                self.unprocessed_pending_len = None;
                (padding_len, data_len)
            }
        };

        if let Some(ref mut opening_key) = self.opening_key
            && opening_key
                .open_in_place(
                    Aad::empty(),
                    &mut self.unprocessed_buf[self.unprocessed_start_offset
                        ..self.unprocessed_start_offset + data_len - padding_len],
                )
                .is_err()
        {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "open failed for data",
            ));
        }

        let processed_data_len = data_len - padding_len - self.tag_len;
        let payload_start = self.unprocessed_start_offset;
        self.processed_buf
            [self.processed_end_offset..self.processed_end_offset + processed_data_len]
            .copy_from_slice(
                &self.unprocessed_buf[payload_start..payload_start + processed_data_len],
            );

        self.processed_end_offset += processed_data_len;
        self.unprocessed_start_offset += data_len;

        if self.unprocessed_start_offset == self.unprocessed_end_offset {
            self.unprocessed_start_offset = 0;
            self.unprocessed_end_offset = 0;
        }

        Ok(
            if processed_data_len == 0 && self.is_udp && self.tag_len > 0 {
                self.processed_empty_message = true;
                DecryptState::Success
            } else if processed_data_len == 0 {
                DecryptState::ReceivedEof
            } else {
                DecryptState::Success
            },
        )
    }

    fn check_transport_eof(&self) -> std::io::Result<()> {
        if self.read_header_state != ReadHeaderState::Done
            || self.unprocessed_pending_len.is_some()
            || self.unprocessed_end_offset != self.unprocessed_start_offset
        {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "truncated VMess frame",
            ));
        }
        Ok(())
    }

    fn read_processed_message(&mut self, buf: &mut ReadBuf<'_>) -> std::io::Result<()> {
        if self.processed_empty_message {
            self.processed_empty_message = false;
            return Ok(());
        }
        if buf.remaining() < self.processed_end_offset - self.processed_start_offset {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "buffer too small for VMess datagram",
            ));
        }
        self.read_processed(buf);
        Ok(())
    }

    fn message_eof(&self) -> std::io::Result<()> {
        if self.is_udp && self.tag_len > 0 {
            Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "VMess datagram transport closed",
            ))
        } else {
            Ok(())
        }
    }

    fn read_processed(&mut self, buf: &mut ReadBuf<'_>) {
        assert!(
            self.processed_end_offset > 0,
            "called without any processed data"
        );

        let available_len = self.processed_end_offset - self.processed_start_offset;

        let unfilled_len = buf.remaining();

        let write_amount = std::cmp::min(unfilled_len, available_len);
        assert!(
            write_amount > 0,
            "no data to write (available_len = {available_len}, unfilled_len = {unfilled_len})",
        );

        buf.put_slice(
            &self.processed_buf
                [self.processed_start_offset..self.processed_start_offset + write_amount],
        );

        let new_processed_start_offset = self.processed_start_offset + write_amount;
        if new_processed_start_offset == self.processed_end_offset {
            self.processed_start_offset = 0;
            self.processed_end_offset = 0;
        } else {
            self.processed_start_offset = new_processed_start_offset;
        }
    }

    fn reset_unprocessed_buf_offset(&mut self) {
        assert!(
            self.unprocessed_start_offset > 0
                && self.unprocessed_end_offset > self.unprocessed_start_offset
        );

        self.unprocessed_buf.copy_within(
            self.unprocessed_start_offset..self.unprocessed_end_offset,
            0,
        );
        self.unprocessed_end_offset -= self.unprocessed_start_offset;
        self.unprocessed_start_offset = 0;
    }
}

#[cfg(test)]
mod tests;
