//! Isolated protocol test driver; excluded from the release build and installation.
fn main() {
    aerobox_for_linux::net::fixture::main_with_build_info(
        env!("AEROBOX_VERSION"),
        env!("AEROBOX_TARGET"),
        env!("AEROBOX_COMPILER"),
    );
}
