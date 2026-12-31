//! Host-side entry to the same configuration check used by the Android JNI API.
use std::io::{self, Read};

fn main() {
    if let Err(error) = check() {
        eprintln!("{error}");
        std::process::exit(1);
    }
}

fn check() -> io::Result<()> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    if args.len() == 2 && args[0] == "--check-rules" {
        shoes::network::rule_set::validate_file(std::path::Path::new(&args[1]), true)?;
        println!("{{\"ok\":true}}");
        return Ok(());
    }
    let runtime = aerobox::AndroidRuntime::new()?;
    if args.len() == 2 && args[0] == "--storage" {
        runtime.set_storage_directory(std::path::Path::new(&args[1]))?;
    } else if !args.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "expected --check-rules PATH, or configuration JSON on stdin with optional --storage DIRECTORY",
        ));
    }
    let mut document = String::new();
    io::stdin().read_to_string(&mut document)?;
    let details = runtime.check_details(&document)?;
    println!("{details}");
    Ok(())
}
