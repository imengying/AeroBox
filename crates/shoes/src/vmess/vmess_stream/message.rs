use std::pin::Pin;
use std::task::{Context, Poll};

use aerobox_primitives::aead::Aad;
use futures::ready;
use rand::Rng;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use super::{DecryptState, MAX_PADDING_LEN, ReadHeaderState, VmessStream};
use crate::async_stream::{
    AsyncFlushMessage, AsyncMessageStream, AsyncReadMessage, AsyncShutdownMessage,
    AsyncWriteMessage,
};

impl AsyncReadMessage for VmessStream {
    fn read_message_eof_on_empty(&self) -> bool {
        !(self.is_udp && self.tag_len > 0)
    }

    fn poll_read_message(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        self.check_read_failure()?;
        let result = self.as_mut().poll_read_message_inner(cx, buf);
        if let Poll::Ready(Err(error)) = &result {
            self.poison_read(error);
        }
        result
    }
}

impl VmessStream {
    fn poll_read_message_inner(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let this = self.get_mut();

        if this.processed_empty_message {
            return Poll::Ready(this.read_processed_message(buf));
        }
        if this.is_eof {
            return Poll::Ready(this.message_eof());
        }

        if this.read_header_state != ReadHeaderState::Done && !this.is_eof {
            loop {
                let mut read_buf =
                    ReadBuf::new(&mut this.unprocessed_buf[this.unprocessed_end_offset..]);
                ready!(Pin::new(&mut this.stream).poll_read(cx, &mut read_buf))?;
                let len = read_buf.filled().len();
                if len == 0 {
                    this.check_transport_eof()?;
                    this.is_eof = true;
                    return Poll::Ready(this.message_eof());
                }
                this.unprocessed_end_offset += len;
                this.process_read_header()?;
                if this.read_header_state == ReadHeaderState::Done {
                    break;
                }
            }

            // We probably already have some user data ready to be processed, so we need
            // to do so immediately since we go straight to a poll_read below.
            loop {
                match this.try_decrypt()? {
                    DecryptState::NeedData => {
                        break;
                    }
                    DecryptState::ReceivedEof => {
                        this.is_eof = true;
                        break;
                    }
                    DecryptState::BufferFull => {
                        assert!(this.processed_end_offset > 0);
                        this.read_processed_message(buf)?;
                        return Poll::Ready(Ok(()));
                    }
                    DecryptState::Success => break,
                }
            }
        }

        if this.processed_end_offset > 0 || this.processed_empty_message {
            this.read_processed_message(buf)?;
            return Poll::Ready(Ok(()));
        }
        if this.is_eof {
            return Poll::Ready(this.message_eof());
        }

        match this.try_decrypt()? {
            DecryptState::NeedData => {}
            DecryptState::ReceivedEof => {
                this.is_eof = true;
            }
            DecryptState::BufferFull => {
                assert!(this.processed_end_offset > 0);
                this.read_processed_message(buf)?;
                return Poll::Ready(Ok(()));
            }
            DecryptState::Success => {
                this.read_processed_message(buf)?;
                return Poll::Ready(Ok(()));
            }
        }

        if this.is_eof {
            return Poll::Ready(this.message_eof());
        }

        loop {
            if this.unprocessed_end_offset == this.unprocessed_buf.len() {
                this.reset_unprocessed_buf_offset();
                assert!(this.unprocessed_end_offset < this.unprocessed_buf.len());
            }

            let mut read_buf =
                ReadBuf::new(&mut this.unprocessed_buf[this.unprocessed_end_offset..]);
            ready!(Pin::new(&mut this.stream).poll_read(cx, &mut read_buf))?;

            let len = read_buf.filled().len();

            if len == 0 {
                this.check_transport_eof()?;
                this.is_eof = true;
                if this.processed_end_offset > 0 {
                    this.read_processed_message(buf)?;
                    return Poll::Ready(Ok(()));
                }
                return Poll::Ready(this.message_eof());
            }

            this.unprocessed_end_offset += len;

            match this.try_decrypt()? {
                DecryptState::NeedData => {}
                DecryptState::ReceivedEof => {
                    this.is_eof = true;
                    return Poll::Ready(this.message_eof());
                }
                DecryptState::BufferFull => {
                    assert!(this.processed_end_offset > 0);
                    this.read_processed_message(buf)?;
                    return Poll::Ready(Ok(()));
                }
                DecryptState::Success => {
                    this.read_processed_message(buf)?;
                    return Poll::Ready(Ok(()));
                }
            }
        }
    }
}

impl AsyncWriteMessage for VmessStream {
    fn poll_write_message(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<()>> {
        let this = self.get_mut();

        if buf.is_empty() && this.tag_len == 0 {
            return Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "VMess none/zero native UDP cannot represent an empty datagram; use XUDP or packetaddr",
            )));
        }

        // the write cache is not used in message mode.
        assert!(this.write_cache_size == 0);

        let header_len = if this.write_length_key.is_some() {
            18
        } else {
            2
        };
        let padding_reserve = if this
            .write_length_mask
            .as_ref()
            .is_some_and(|mask| mask.enable_padding)
        {
            MAX_PADDING_LEN - 1
        } else {
            0
        };
        let max_payload = (u16::MAX as usize)
            .min(this.write_packet.len().saturating_sub(header_len))
            .saturating_sub(this.tag_len + padding_reserve);
        if buf.len() > max_payload {
            return Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "VMess message exceeds the frame payload limit",
            )));
        }

        if let Some(prefix) = this.pending_prefix_write.take() {
            // we need to handle this here because we do not call create_write_packet
            // for UDP streams
            assert!(this.write_packet_end_offset == 0);
            let prefix_len = prefix.len();
            this.write_packet[0..prefix_len].copy_from_slice(&prefix);
            this.write_packet_end_offset = prefix_len;
        }

        if this.write_packet_end_offset > 0 {
            match this.do_write_packet(cx) {
                Ok(all_written) => {
                    if !all_written {
                        return Poll::Pending;
                    }
                }
                Err(e) => {
                    return Poll::Ready(Err(e));
                }
            }
        }
        let (padding_len, length_mask) = match this.write_length_mask {
            Some(ref mut mask) => {
                if this.write_length_key.is_some() {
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
                }
            }
            None => (0, 0),
        };

        let metadata_size = header_len + padding_len + this.tag_len;

        let available_space = this.write_packet.len() - metadata_size;
        if available_space < buf.len() {
            return Poll::Ready(Err(std::io::Error::other("write payload is too large")));
        }

        let write_packet_size = buf.len() + padding_len + this.tag_len;
        let write_packet_size = if this.write_length_key.is_some() {
            (write_packet_size as u16).wrapping_sub(16)
        } else {
            (write_packet_size as u16) ^ length_mask
        };

        this.write_packet[0] = (write_packet_size >> 8) as u8;
        this.write_packet[1] = (write_packet_size & 0xff) as u8;

        if let Some(key) = &mut this.write_length_key {
            let tag = key
                .seal_in_place_separate_tag(Aad::empty(), &mut this.write_packet[..2])
                .map_err(|_| std::io::Error::other("VMess length encryption failed"))?;
            this.write_packet[2..18].copy_from_slice(tag.as_ref());
        }
        let payload_start = header_len;
        let mut end_index = payload_start + buf.len();
        this.write_packet[payload_start..end_index].copy_from_slice(buf);

        if let Some(ref mut sealing_key) = this.sealing_key {
            let tag = sealing_key
                .seal_in_place_separate_tag(
                    Aad::empty(),
                    &mut this.write_packet[header_len..end_index],
                )
                .map_err(|err| std::io::Error::other(format!("failed to seal message: {err}")))?;

            this.write_packet[end_index..end_index + this.tag_len].copy_from_slice(tag.as_ref());

            end_index += this.tag_len;
        }

        if padding_len > 0 {
            rand::rng().fill_bytes(&mut this.write_packet[end_index..end_index + padding_len]);
            end_index += padding_len;
        }
        this.write_packet_end_offset = end_index;

        Poll::Ready(Ok(()))
    }
}

impl AsyncFlushMessage for VmessStream {
    fn poll_flush_message(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let this = self.get_mut();

        // the write cache is not used in message mode.
        assert!(this.write_cache_size == 0);

        if this.write_packet_end_offset > 0 {
            match this.do_write_packet(cx) {
                Ok(all_written) => {
                    if !all_written {
                        return Poll::Pending;
                    }
                }
                Err(e) => {
                    return Poll::Ready(Err(e));
                }
            }
        }

        ready!(Pin::new(&mut this.stream).poll_flush(cx))?;

        Poll::Ready(Ok(()))
    }
}

impl AsyncShutdownMessage for VmessStream {
    fn poll_shutdown_message(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        if self.is_udp {
            // A checksum/tag-only frame is a valid empty UDP packet, not a
            // shutdown sentinel. Finish buffered data and close the transport.
            ready!(self.as_mut().poll_flush_message(cx))?;
            Pin::new(&mut self.get_mut().stream).poll_shutdown(cx)
        } else {
            self.poll_shutdown(cx)
        }
    }
}

impl AsyncMessageStream for VmessStream {}
