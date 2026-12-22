//! Nexora node binary.

fn main() {
    env_logger::init();
    log::info!("Nexora node starting...");
    println!("🌍 Nexora — Proof of Regional Activity Blockchain");
    println!("   Version: {}", env!("CARGO_PKG_VERSION"));
}
