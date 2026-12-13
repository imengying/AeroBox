/// Kept independent of UI backends so packaging checks can exercise the real CLI format.
pub fn display(version: &str, revision: &str) -> String {
    format!("AeroBox {version} ({revision}) · Rust / Slint")
}
