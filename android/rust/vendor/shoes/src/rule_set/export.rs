//! Validation for application-managed rule files using the runtime's decoder.
use super::{MAX_INPUT, singbox, srs};
use crate::rules::{Compiler, invalid};
use std::{
    fs::File,
    io::{self, Read},
    path::Path,
};

pub fn validate_bytes(bytes: &[u8], binary: bool) -> io::Result<()> {
    if bytes.len() > MAX_INPUT {
        return Err(invalid("rule source exceeds 64 MiB"));
    }
    Compiler::default().source(|compiler| {
        compiler.charge(bytes.len().saturating_mul(if binary { 2 } else { 4 }), 0)?;
        if binary {
            srs::decode(bytes, compiler)
        } else {
            singbox::decode(bytes, compiler)
        }
    })?;
    Ok(())
}

/// Open once and bound both disk reads and compilation before an atomic install.
pub fn validate_file(path: &Path, binary: bool) -> io::Result<()> {
    let file = File::open(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() || metadata.len() > MAX_INPUT as u64 {
        return Err(invalid(
            "rule source must be a regular file of at most 64 MiB",
        ));
    }
    let mut bytes = Vec::new();
    file.take(MAX_INPUT as u64 + 1).read_to_end(&mut bytes)?;
    validate_bytes(&bytes, binary)
}
