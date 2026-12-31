//! Real netlink regression in a disposable namespace; never touches host routes.
use super::*;
use crate::runtime::session::{NetworkState, Session as ProxySession};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const NAME: &str = "platform::desktop::linux::tests::proxy_monitor::proxy_routes_recover_and_route_less_loopback_stays_usable";
const PARENT: &str = "AEROBOX_PROXY_MONITOR_PARENT_NETNS";

async fn socks(address: std::net::SocketAddr) -> io::Result<tokio::net::TcpStream> {
    let mut stream = tokio::net::TcpStream::connect(address).await?;
    stream.write_all(&[5, 1, 0]).await?;
    let mut reply = [0; 2];
    stream.read_exact(&mut reply).await?;
    assert_eq!(reply, [5, 0]);
    Ok(stream)
}

async fn scenario() -> io::Result<()> {
    run("ip", &["link", "set", "lo", "up"])?;
    let reserved = std::net::TcpListener::bind("127.0.0.1:0")?;
    let address = reserved.local_addr()?;
    drop(reserved);
    let configs = serde_json::from_value(json!([
        {"address":address.to_string(),"protocol":{"type":"socks"}}
    ]))?;
    let session = ProxySession::start(configs).await?;
    let mut state = session.subscribe_network_state();
    assert_eq!(session.network_state(), NetworkState::Running);
    let mut local = socks(address).await?;

    run("ip", &["link", "add", "proxy-underlay", "type", "dummy"])?;
    run("ip", &["link", "set", "proxy-underlay", "up"])?;
    run(
        "ip",
        &["addr", "add", "192.0.2.1/24", "dev", "proxy-underlay"],
    )?;
    run(
        "ip",
        &[
            "route",
            "add",
            "default",
            "via",
            "192.0.2.2",
            "dev",
            "proxy-underlay",
        ],
    )?;
    // Wait for the actor to retire the old generation when the first physical
    // path appears; continuing local requests then use the recovered generation.
    assert_eq!(local.read(&mut [0]).await?, 0);
    state
        .wait_for(|state| *state == NetworkState::Running)
        .await
        .map_err(io::Error::other)?;
    let mut old = socks(address).await?;
    run(
        "ip",
        &[
            "route",
            "del",
            "default",
            "via",
            "192.0.2.2",
            "dev",
            "proxy-underlay",
        ],
    )?;
    state
        .wait_for(|state| *state == NetworkState::WaitingForNetwork)
        .await
        .map_err(io::Error::other)?;
    assert!(session.is_running());
    assert_eq!(old.read(&mut [0]).await?, 0);
    assert_eq!(session.stats().await?.active_connections, 0);

    run(
        "ip",
        &[
            "route",
            "add",
            "default",
            "via",
            "192.0.2.2",
            "dev",
            "proxy-underlay",
        ],
    )?;
    state
        .wait_for(|state| *state == NetworkState::Running)
        .await
        .map_err(io::Error::other)?;
    let _resumed = socks(address).await?;
    let links: serde_json::Value = serde_json::from_str(&run("ip", &["-j", "link", "show"])?)?;
    assert!(
        links
            .as_array()
            .unwrap()
            .iter()
            .all(|link| link["ifname"] != "aerobox0")
    );
    session.shutdown().await?;
    Ok(())
}

#[test]
#[ignore = "requires an isolated user/network namespace and iproute2"]
fn proxy_routes_recover_and_route_less_loopback_stays_usable() -> io::Result<()> {
    let namespace = std::fs::read_link("/proc/self/ns/net")?;
    if let Some(parent) = std::env::var_os(PARENT) {
        assert_ne!(
            namespace.as_os_str(),
            parent,
            "refusing to change host network"
        );
        return tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?
            .block_on(async { tokio::time::timeout(Duration::from_secs(20), scenario()).await? });
    }
    let output = std::process::Command::new("unshare")
        .args(["--user", "--map-root-user", "--net", "--"])
        .arg(std::env::current_exe()?)
        .args([
            "--exact",
            NAME,
            "--ignored",
            "--nocapture",
            "--test-threads=1",
        ])
        .env(PARENT, namespace.as_os_str())
        .output()?;
    shoes_test_support::isolated::assert_one_test_passed(&output);
    Ok(())
}
