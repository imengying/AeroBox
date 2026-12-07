//! Length bounded messages with at most one SCM_RIGHTS descriptor.
use serde::{Serialize, de::DeserializeOwned};
use std::{
    io::{self, Read, Write},
    os::{
        fd::{AsRawFd, BorrowedFd, FromRawFd, OwnedFd},
        unix::net::UnixStream,
    },
};

const LIMIT: usize = 16 * 1024 * 1024;

pub(super) fn send<T: Serialize>(
    socket: &mut UnixStream,
    value: &T,
    descriptor: Option<BorrowedFd<'_>>,
) -> io::Result<()> {
    let data = serde_json::to_vec(value).map_err(io::Error::other)?;
    if data.len() > LIMIT {
        return Err(io::Error::other("permission message exceeds limit"));
    }
    let mut header = (data.len() as u32).to_be_bytes();
    let mut vector = libc::iovec {
        iov_base: header.as_mut_ptr().cast(),
        iov_len: header.len(),
    };
    // usize storage guarantees the alignment required by cmsghdr.
    let mut control = [0usize; 8];
    let mut message: libc::msghdr = unsafe { std::mem::zeroed() };
    message.msg_iov = &mut vector;
    message.msg_iovlen = 1;
    if let Some(fd) = descriptor {
        message.msg_control = control.as_mut_ptr().cast();
        message.msg_controllen =
            unsafe { libc::CMSG_SPACE(std::mem::size_of::<i32>() as u32) } as usize;
        unsafe {
            let cmsg = libc::CMSG_FIRSTHDR(&message);
            (*cmsg).cmsg_level = libc::SOL_SOCKET;
            (*cmsg).cmsg_type = libc::SCM_RIGHTS;
            (*cmsg).cmsg_len = libc::CMSG_LEN(std::mem::size_of::<i32>() as u32) as usize;
            libc::CMSG_DATA(cmsg).cast::<i32>().write(fd.as_raw_fd());
        }
    }
    let written = loop {
        let n = unsafe { libc::sendmsg(socket.as_raw_fd(), &message, libc::MSG_NOSIGNAL) };
        if n >= 0 {
            break n as usize;
        }
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::Interrupted {
            return Err(error);
        }
    };
    if written == 0 {
        return Err(io::ErrorKind::WriteZero.into());
    }
    socket.write_all(&header[written..])?;
    socket.write_all(&data)
}

pub(super) fn receive<T: DeserializeOwned>(
    socket: &mut UnixStream,
) -> io::Result<(T, Option<OwnedFd>)> {
    let mut header = [0u8; 4];
    let mut vector = libc::iovec {
        iov_base: header.as_mut_ptr().cast(),
        iov_len: header.len(),
    };
    let mut control = [0usize; 8];
    let mut message: libc::msghdr = unsafe { std::mem::zeroed() };
    message.msg_iov = &mut vector;
    message.msg_iovlen = 1;
    message.msg_control = control.as_mut_ptr().cast();
    message.msg_controllen = std::mem::size_of_val(&control);
    let length = loop {
        let n = unsafe { libc::recvmsg(socket.as_raw_fd(), &mut message, libc::MSG_CMSG_CLOEXEC) };
        if n >= 0 {
            break n as usize;
        }
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::Interrupted {
            return Err(error);
        }
    };
    let mut descriptors = Vec::new();
    unsafe {
        let mut cmsg = libc::CMSG_FIRSTHDR(&message);
        while !cmsg.is_null() {
            if (*cmsg).cmsg_level == libc::SOL_SOCKET && (*cmsg).cmsg_type == libc::SCM_RIGHTS {
                let payload_len = (*cmsg).cmsg_len.saturating_sub(libc::CMSG_LEN(0) as usize);
                let count = payload_len / std::mem::size_of::<i32>();
                for index in 0..count {
                    descriptors.push(OwnedFd::from_raw_fd(
                        libc::CMSG_DATA(cmsg).cast::<i32>().add(index).read(),
                    ));
                }
            }
            cmsg = libc::CMSG_NXTHDR(&message, cmsg);
        }
    }
    if message.msg_flags & libc::MSG_CTRUNC != 0 || descriptors.len() > 1 {
        return Err(io::Error::other("invalid permission message descriptors"));
    }
    if length == 0 {
        return Err(io::ErrorKind::UnexpectedEof.into());
    }
    socket.read_exact(&mut header[length..])?;
    let size = u32::from_be_bytes(header) as usize;
    if size > LIMIT {
        return Err(io::Error::other("permission message exceeds limit"));
    }
    let mut data = vec![0; size];
    socket.read_exact(&mut data)?;
    Ok((
        serde_json::from_slice(&data).map_err(io::Error::other)?,
        descriptors.pop(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn transfers_owned_descriptors_and_detects_disconnect() {
        use std::os::fd::AsFd;
        let (mut first, mut second) = UnixStream::pair().unwrap();
        let mut file = tempfile::tempfile().unwrap();
        file.write_all(b"descriptor contents").unwrap();
        send(&mut first, &"hello", Some(file.as_fd())).unwrap();
        let (data, received): (String, _) = receive(&mut second).unwrap();
        assert_eq!(data, "hello");
        let received = received.unwrap();
        assert_ne!(received.as_raw_fd(), file.as_raw_fd());
        assert_ne!(
            unsafe { libc::fcntl(received.as_raw_fd(), libc::F_GETFD) } & libc::FD_CLOEXEC,
            0
        );
        let file = std::fs::File::from(received);
        assert_eq!(file.metadata().unwrap().len(), 19);
        drop(first);
        assert_eq!(
            receive::<String>(&mut second).unwrap_err().kind(),
            io::ErrorKind::UnexpectedEof
        );
    }
}
