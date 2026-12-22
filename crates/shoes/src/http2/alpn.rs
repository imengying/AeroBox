//! Check negotiated TLS protocols before writing HTTP framing.
use std::io;

pub(crate) fn validate_http1(alpn: Option<&[u8]>) -> io::Result<()> {
    validate(alpn, "http/1.1", true)
}

pub(crate) fn validate_http2(alpn: Option<&[u8]>) -> io::Result<()> {
    validate(alpn, "h2", false)
}

fn validate(alpn: Option<&[u8]>, expected: &str, allow_absent: bool) -> io::Result<()> {
    if alpn == Some(expected.as_bytes()) || (allow_absent && alpn.is_none()) {
        Ok(())
    } else {
        Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("HTTP transport requires {expected} TLS ALPN"),
        ))
    }
}
