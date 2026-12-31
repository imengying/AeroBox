use std::pin::Pin;
use std::task::{Context, Poll};

use aerobox_primitives::aead::Aad;
use futures::ready;
use rand::Rng;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use super::{
    DecryptState, MAX_ENCRYPTED_WRITE_DATA_SIZE, MAX_PADDING_LEN, ReadHeaderState, ShutdownState,
    VmessStream,
};
use crate::transport::async_stream::{AsyncPing, AsyncStream};

impl VmessStream {
    pub(super) fn create_write_packet(&mut self) -> std::io::Result<bool> {
        // If we have a pending prefix, prepend it to the write_packet buffer
        // so that the response header and first data packet go out together.
        if let Some(prefix) = self.pending_prefix_write.take() {
            assert!(self.write_packet_end_offset == 0);
            let prefix_len = prefix.len();
            self.write_packet[0..prefix_len].copy_from_slice(&prefix);
            self.write_packet_end_offset = prefix_len;
        }

        // note that this should allow creating an empty packet.
        let write_packet_space = self.write_packet.len() - self.write_packet_end_offset;
        if self.raw_body {
            let count = self.write_cache_size.min(write_packet_space);
            if count == 0 {
                return Ok(self.write_cache_size == 0);
            }
            self.write_packet[self.write_packet_end_offset..self.write_packet_end_offset + count]
                .copy_from_slice(&self.write_cache[..count]);
            self.write_packet_end_offset += count;
            self.write_cache
                .copy_within(count..self.write_cache_size, 0);
            self.write_cache_size -= count;
            return Ok(true);
        }
        let max_padding_len = if self.write_length_mask.is_some() {
            MAX_PADDING_LEN
        } else {
            0
        };

        let header_len = if self.write_length_key.is_some() {
            18
        } else {
            2
        };
        let max_metadata_size = header_len + max_padding_len + self.tag_len;
        if max_metadata_size >= write_packet_space {
            return Ok(false);
        }

        // TODO: allow peeking so that we don't need to use MAX_PADDING_LEN above.
        let (padding_len, length_mask) = match self.write_length_mask {
            Some(ref mut mask) => {
                if self.write_length_key.is_some() {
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

        let metadata_size = header_len + padding_len + self.tag_len;
        let max_data_size = std::cmp::min(
            write_packet_space - metadata_size,
            MAX_ENCRYPTED_WRITE_DATA_SIZE - padding_len - self.tag_len,
        );
        let data_size = std::cmp::min(max_data_size, self.write_cache_size);

        let write_packet_size: usize = data_size + padding_len + self.tag_len;
        assert!(write_packet_size + header_len <= self.write_packet.len());

        let mut next_index = self.write_packet_end_offset;

        let write_packet_size = if self.write_length_key.is_some() {
            (write_packet_size as u16).wrapping_sub(16)
        } else {
            (write_packet_size as u16) ^ length_mask
        };
        self.write_packet[next_index] = (write_packet_size >> 8) as u8;
        self.write_packet[next_index + 1] = (write_packet_size & 0xff) as u8;

        if let Some(key) = &mut self.write_length_key {
            let tag = key
                .seal_in_place_separate_tag(
                    Aad::empty(),
                    &mut self.write_packet[next_index..next_index + 2],
                )
                .map_err(|_| std::io::Error::other("VMess length encryption failed"))?;
            self.write_packet[next_index + 2..next_index + 18].copy_from_slice(tag.as_ref());
        }
        next_index += header_len;
        self.write_packet[next_index..next_index + data_size]
            .copy_from_slice(&self.write_cache[0..data_size]);

        match self.sealing_key {
            Some(ref mut sealing_key) => {
                let tag = sealing_key
                    .seal_in_place_separate_tag(
                        Aad::empty(),
                        &mut self.write_packet[next_index..next_index + data_size],
                    )
                    .map_err(|_| std::io::Error::other("VMess payload encryption failed"))?;
                next_index += data_size;

                self.write_packet[next_index..next_index + self.tag_len]
                    .copy_from_slice(tag.as_ref());
                next_index += self.tag_len;
            }
            None => {
                next_index += data_size;
            }
        }

        if padding_len > 0 {
            rand::rng().fill_bytes(&mut self.write_packet[next_index..next_index + padding_len]);
            next_index += padding_len;
        }

        self.write_packet_end_offset = next_index;

        // TODO: keep track of start/stop offset instead?
        if data_size == self.write_cache_size {
            self.write_cache_size = 0;
        } else {
            self.write_cache
                .copy_within(data_size..self.write_cache_size, 0);
            self.write_cache_size -= data_size;
        }

        Ok(true)
    }

    #[inline]
    pub(super) fn do_write_packet(&mut self, cx: &mut Context<'_>) -> std::io::Result<bool> {
        // returns true when everything is written.
        loop {
            let remaining_data =
                &self.write_packet[self.write_packet_start_offset..self.write_packet_end_offset];

            match Pin::new(&mut self.stream).poll_write(cx, remaining_data) {
                Poll::Ready(Ok(written)) => {
                    if written == 0 {
                        // eof, TODO fix
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::UnexpectedEof,
                            "write packet eof",
                        ));
                    }
                    self.write_packet_start_offset += written;
                    if self.write_packet_start_offset == self.write_packet_end_offset {
                        self.write_packet_start_offset = 0;
                        self.write_packet_end_offset = 0;
                        return Ok(true);
                    }
                }
                Poll::Ready(Err(e)) => {
                    return Err(e);
                }
                Poll::Pending => {
                    return Ok(false);
                }
            }
        }
    }

    fn poll_read_inner(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let this = self.get_mut();

        if this.read_header_state != ReadHeaderState::Done && !this.is_eof {
            loop {
                let mut read_buf =
                    ReadBuf::new(&mut this.unprocessed_buf[this.unprocessed_end_offset..]);
                ready!(Pin::new(&mut this.stream).poll_read(cx, &mut read_buf))?;
                let len = read_buf.filled().len();
                if len == 0 {
                    this.check_transport_eof()?;
                    this.is_eof = true;
                    return Poll::Ready(Ok(()));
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
                        this.read_processed(buf);
                        return Poll::Ready(Ok(()));
                    }
                    DecryptState::Success => {
                        continue;
                    }
                }
            }
        }

        if this.processed_end_offset > 0 {
            this.read_processed(buf);
            return Poll::Ready(Ok(()));
        } else if this.is_eof {
            return Poll::Ready(Ok(()));
        }

        loop {
            // BufferFull can leave a complete encrypted chunk after the caller
            // drains processed bytes. Consume it before polling the transport.
            loop {
                match this.try_decrypt()? {
                    DecryptState::Success => continue,
                    DecryptState::ReceivedEof => {
                        this.is_eof = true;
                        break;
                    }
                    DecryptState::NeedData | DecryptState::BufferFull => break,
                }
            }
            if this.processed_end_offset > 0 {
                this.read_processed(buf);
                return Poll::Ready(Ok(()));
            }
            if this.is_eof {
                return Poll::Ready(Ok(()));
            }
            if this.unprocessed_end_offset == this.unprocessed_buf.len() {
                this.reset_unprocessed_buf_offset();
                assert!(this.unprocessed_end_offset < this.unprocessed_buf.len());
            }

            let mut read_buf =
                ReadBuf::new(&mut this.unprocessed_buf[this.unprocessed_end_offset..]);
            ready!(Pin::new(&mut this.stream).poll_read(cx, &mut read_buf))?;

            let len = read_buf.filled().len();

            // Make sure we have enough space to store the processed data.
            if len == 0 {
                this.check_transport_eof()?;
                this.is_eof = true;
                if this.processed_end_offset > 0 {
                    this.read_processed(buf);
                }
                return Poll::Ready(Ok(()));
            }

            this.unprocessed_end_offset += len;

            // Process some data to free up unprocessed_buf space.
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
                        this.read_processed(buf);
                        return Poll::Ready(Ok(()));
                    }
                    DecryptState::Success => {
                        continue;
                    }
                }
            }

            if this.processed_end_offset > 0 {
                this.read_processed(buf);
                return Poll::Ready(Ok(()));
            }

            if this.is_eof {
                return Poll::Ready(Ok(()));
            }
        }
    }
}

impl AsyncRead for VmessStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        self.check_read_failure()?;
        let result = self.as_mut().poll_read_inner(cx, buf);
        if let Poll::Ready(Err(error)) = &result {
            self.poison_read(error);
        }
        result
    }
}

impl AsyncWrite for VmessStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        let this = self.get_mut();

        let mut cache_space = this.write_cache.len().saturating_sub(this.write_cache_size);

        if cache_space == 0 {
            while this.write_cache_size > 0 && this.create_write_packet()? {}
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
            // now that we've written out all the packet data, create more packets to free up cache
            // space.
            while this.write_cache_size > 0 && this.create_write_packet()? {}
            cache_space = this.write_cache.len().saturating_sub(this.write_cache_size);
            assert!(cache_space > 0);
        }

        let write_count = std::cmp::min(cache_space, buf.len());

        this.write_cache[this.write_cache_size..this.write_cache_size + write_count]
            .copy_from_slice(&buf[0..write_count]);
        this.write_cache_size += write_count;

        Poll::Ready(Ok(write_count))
    }

    fn poll_flush(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let this = self.get_mut();

        if this.write_cache_size == 0 && this.write_packet_end_offset == 0 {
            return Pin::new(&mut this.stream).poll_flush(cx);
        }

        // Create a new write frame when flush is called when we don't have one.
        while this.write_cache_size > 0 || this.write_packet_end_offset > 0 {
            while this.write_cache_size > 0 && this.create_write_packet()? {}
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
            ready!(Pin::new(&mut this.stream).poll_flush(cx))?;
        }
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let mut this = self.get_mut();

        loop {
            match this.shutdown_state {
                ShutdownState::WriteRemainingData => {
                    if this.write_cache_size > 0 {
                        // create data packets.
                        while this.write_cache_size > 0 && this.create_write_packet()? {}
                    }

                    // create the empty packet.
                    // it's possible that the write_packet buffer contains the server response,
                    // and the empty shutdown packet together, ready to send off together.
                    if this.write_cache_size == 0 && this.create_write_packet()? {
                        this.shutdown_state = ShutdownState::WriteEmptyPacket;
                        continue;
                    }
                    // if we cannot create the empty packet, the write_packet buffer must
                    // be too full, so flush and try again.
                    ready!(Pin::new(&mut this).poll_flush(cx))?;
                }
                ShutdownState::WriteEmptyPacket => {
                    ready!(Pin::new(&mut this).poll_flush(cx))?;
                    this.shutdown_state = ShutdownState::PollShutdown;
                }
                ShutdownState::PollShutdown => {
                    ready!(Pin::new(&mut this.stream).poll_shutdown(cx))?;
                    break;
                }
            }
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncPing for VmessStream {
    fn supports_ping(&self) -> bool {
        self.stream.supports_ping()
    }

    fn poll_write_ping(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<std::io::Result<bool>> {
        Pin::new(&mut self.stream).poll_write_ping(cx)
    }
}

impl AsyncStream for VmessStream {
    fn tcp_socket_control(
        &self,
    ) -> std::io::Result<Option<crate::transport::tcp::socket_control::TcpSocketControl>> {
        self.stream.tcp_socket_control()
    }

    fn local_addr(&self) -> Option<std::net::SocketAddr> {
        self.stream.local_addr()
    }

    fn peer_addr(&self) -> Option<std::net::SocketAddr> {
        self.stream.peer_addr()
    }
}
