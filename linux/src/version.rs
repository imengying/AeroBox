/// Kept independent of GTK so packaging checks can exercise the real CLI format.
pub fn display(version: &str, revision: &str) -> String {
    format!("AeroBox {version} ({revision}) · Rust / GTK4 / Wayland")
}
