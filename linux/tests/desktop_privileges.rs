//! Exercises the real app's helper. A custom harness drops the *main thread's*
//! capabilities before any other threads exist, exactly like desktop startup.
mod support;
#[path = "support/tun_benchmark.rs"]
mod tun_benchmark;
#[path = "support/tun_peer.rs"]
#[allow(dead_code)]
mod tun_peer;

use aerobox_for_linux::{
    model::{Store, Subscription},
    privileges,
};
use std::{
    io::{BufRead, Read, Write},
    net::{TcpStream, UdpSocket},
    process::{Command, Stdio},
    time::Duration,
};

fn ip(args: &[&str]) {
    let output = Command::new("ip").args(args).output().unwrap();
    assert!(
        output.status.success(),
        "ip {args:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

fn main() {
    if std::env::args().any(|arg| arg == "--bench-peer") {
        tun_benchmark::peer_main();
        return;
    }
    if std::env::args().any(|arg| arg == "--bench-client") {
        tun_benchmark::client_main();
        return;
    }
    if std::env::args().any(|arg| arg == "--peer") {
        assert_private_namespace();
        let peer = tun_peer::Peer::new();
        let bootstrap = tun_peer::BootstrapDns::new();
        println!("{} {}", peer.address(), bootstrap.address());
        std::io::stdout().flush().unwrap();
        let mut byte = [0];
        let _ = std::io::stdin().read(&mut byte);
        return;
    }
    if std::env::args().any(|arg| arg == "--worker") {
        worker();
        return;
    }
    let benchmark = tun_benchmark::Options::from_args();
    if benchmark.is_none() && !std::env::args().any(|arg| arg == "--run") {
        println!(
            "desktop_privileges: skipped; pass --run for isolated checks or --bench-tun [--bytes=N] for a bounded TUN baseline"
        );
        return;
    }
    let mut command = Command::new("timeout");
    command
        .args([
            "--kill-after=5s",
            "120s",
            "unshare",
            "--user",
            "--map-root-user",
            "--net",
            "--mount",
        ])
        .arg(std::env::current_exe().unwrap())
        .arg("--worker")
        .env("AEROBOX_TUN_TEST_NAMESPACE", "1")
        .env(
            "AEROBOX_PRIVILEGES_PARENT_NETNS",
            std::fs::read_link("/proc/self/ns/net").unwrap(),
        );
    if let Some(benchmark) = benchmark {
        command
            .arg("--bench-tun")
            .arg(format!("--bytes={}", benchmark.bytes));
    }
    let output = command.output().unwrap();
    assert!(
        output.status.success(),
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    print!("{}", String::from_utf8_lossy(&output.stdout));
}

fn assert_private_namespace() {
    let parent =
        std::env::var_os("AEROBOX_PRIVILEGES_PARENT_NETNS").expect("namespace test launcher");
    assert_ne!(
        std::fs::read_link("/proc/self/ns/net").unwrap().as_os_str(),
        parent,
        "refusing to modify host networking"
    );
}

fn worker() {
    assert_private_namespace();
    let benchmark = tun_benchmark::Options::from_args();
    let links = Command::new("ip").args(["-j", "link"]).output().unwrap();
    assert!(links.status.success());
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&links.stdout)
            .unwrap()
            .as_array()
            .unwrap()
            .len(),
        1,
        "test requires a fresh network namespace"
    );
    // /tmp is often mounted nosuid, which intentionally ignores file caps.
    // Keep the disposable helper alongside the build output instead.
    let tools = tempfile::Builder::new()
        .prefix("privilege-test-")
        .tempdir_in(
            std::path::Path::new(env!("CARGO_BIN_EXE_AeroBox"))
                .parent()
                .unwrap(),
        )
        .unwrap();
    let system_nft = ["/usr/sbin/nft", "/usr/bin/nft", "/sbin/nft", "/bin/nft"]
        .iter()
        .find_map(|path| std::fs::canonicalize(path).ok())
        .expect("system nft");
    let nft = tools.path().join("nft");
    std::fs::copy(&system_nft, &nft).unwrap();
    for args in [
        vec!["--make-rprivate", "/"],
        vec![
            "--bind",
            nft.to_str().unwrap(),
            system_nft.to_str().unwrap(),
        ],
    ] {
        assert!(Command::new("mount").args(args).status().unwrap().success());
    }
    for args in [
        vec!["link", "set", "lo", "up"],
        vec!["link", "add", "underlay0", "type", "dummy"],
        vec!["addr", "add", "198.51.100.1/24", "dev", "underlay0"],
        vec!["link", "set", "underlay0", "up"],
        vec![
            "-6",
            "addr",
            "add",
            "fe80::2/64",
            "dev",
            "underlay0",
            "nodad",
        ],
        vec![
            "-6",
            "addr",
            "add",
            "2001:db8:1::1/64",
            "dev",
            "underlay0",
            "nodad",
        ],
        vec![
            "route",
            "add",
            "default",
            "via",
            "198.51.100.254",
            "dev",
            "underlay0",
        ],
        vec![
            "-6",
            "route",
            "add",
            "default",
            "via",
            "2001:db8:1::fe",
            "dev",
            "underlay0",
        ],
    ] {
        ip(&args);
    }
    let directory = tempfile::tempdir().unwrap();
    // Synthetic servers run in another process so no privileged fixture
    // thread remains in the application when it drops its capabilities.
    let mut peer = tun_benchmark::OwnedChild::spawn(
        Command::new(std::env::current_exe().unwrap())
            .arg(if benchmark.is_some() {
                "--bench-peer"
            } else {
                "--peer"
            })
            .stdin(Stdio::piped())
            .stdout(Stdio::piped()),
    );
    let mut endpoints = String::new();
    std::io::BufReader::new(peer.0.stdout.take().unwrap())
        .read_line(&mut endpoints)
        .unwrap();
    let endpoints: Vec<_> = endpoints.split_whitespace().collect();
    assert_eq!(endpoints.len(), 2);
    // Authorize only this disposable copy. The waiting process models pkexec's
    // privileged setcap action after the GUI has already dropped capabilities.
    let executable = tools.path().join("AeroBox");
    std::fs::copy(env!("CARGO_BIN_EXE_AeroBox"), &executable).unwrap();
    let mut authorizer = tun_benchmark::OwnedChild::spawn(
        Command::new("sh")
            .args([
                "-eu",
                "-c",
                "read -r ready; exec setcap cap_net_admin,cap_net_raw+ep \"$1\"",
                "authorize-test-helper",
            ])
            .arg(&executable)
            .stdin(Stdio::piped()),
    );
    // Namespace UID 0 must not regain privileges merely by exec. This makes
    // the file capabilities, rather than root's special handling, necessary.
    assert_eq!(
        unsafe { libc::prctl(libc::PR_SET_SECUREBITS, 3, 0, 0, 0) },
        0
    );
    privileges::initialize_test_desktop().unwrap();
    struct Helper;
    impl Drop for Helper {
        fn drop(&mut self) {
            privileges::shutdown();
        }
    }
    let helper = Helper;
    let status = std::fs::read_to_string("/proc/self/status").unwrap();
    for name in ["CapEff:", "CapPrm:", "CapInh:", "CapAmb:"] {
        assert_eq!(
            u64::from_str_radix(
                status
                    .lines()
                    .find(|line| line.starts_with(name))
                    .unwrap()
                    .split_whitespace()
                    .nth(1)
                    .unwrap(),
                16
            )
            .unwrap(),
            0,
            "{name}"
        );
    }
    assert_eq!(unsafe { libc::prctl(libc::PR_GET_DUMPABLE) }, 1);
    assert!(!privileges::available().unwrap());
    // A peer process can perform the same procfs identity read used by portals.
    let root = Command::new("readlink")
        .arg(format!("/proc/{}/root", std::process::id()))
        .output()
        .unwrap();
    assert!(root.status.success());
    let mut store = Store::open(Some(directory.path().into())).unwrap();
    let subscription = Subscription {
        nodes: vec![support::socks_node("peer", endpoints[0].parse().unwrap())],
        ..Default::default()
    };
    store
        .update(|state| {
            state.settings.system_proxy = false;
            state.settings.tun_enabled = false;
            state.settings.ipv6 = true;
            state.settings.bypass_lan = true;
            state.settings.routing_mode = aerobox_for_linux::model::RoutingMode::Global;
            state.settings.sniff = false;
            state.settings.dns_cache = false;
            state.settings.dns_hijack = true;
            state.settings.direct_dns = format!("udp://{}", endpoints[1]);
            state.settings.remote_dns = "udp://resolver.example.test".into();
            state.rulesets.clear();
            state.settings.active_subscription = subscription.id.clone();
            state.subscriptions.push(subscription);
            Ok(())
        })
        .unwrap();
    let service = support::service(store);
    service.start().unwrap();
    let generation = service.status().generation;
    let process = std::process::id();
    // An unrelated child cannot establish the helper; a failed attachment must
    // not replace the running proxy or leak a process/channel.
    assert!(privileges::activate_test_desktop(std::path::Path::new("/bin/false")).is_err());
    assert!(!privileges::available().unwrap());
    assert_eq!(service.status().generation, generation);
    assert!(!service.settings().tun_enabled);
    assert!(privileges::activate_test_desktop(&executable).is_err());
    assert!(!privileges::available().unwrap());
    authorizer
        .0
        .stdin
        .take()
        .unwrap()
        .write_all(b"ready\n")
        .unwrap();
    assert!(authorizer.0.wait().unwrap().success());
    // This is called after Service created its runtime and logging threads.
    // Only exec of the helper regains capabilities in the isolated namespace.
    privileges::activate_test_desktop(&executable).unwrap();
    assert!(privileges::available().unwrap());
    assert_eq!(service.status().generation, generation);
    assert_eq!(std::process::id(), process);
    for thread in std::fs::read_dir("/proc/self/task").unwrap() {
        let status = std::fs::read_to_string(thread.unwrap().path().join("status")).unwrap();
        for name in ["CapEff:", "CapPrm:", "CapInh:", "CapAmb:"] {
            let value = status
                .lines()
                .find(|line| line.starts_with(name))
                .unwrap()
                .split_whitespace()
                .nth(1)
                .unwrap();
            assert_eq!(u64::from_str_radix(value, 16).unwrap(), 0, "{name}");
        }
    }
    assert_eq!(unsafe { libc::prctl(libc::PR_GET_DUMPABLE) }, 1);
    service.set_tun_enabled(true).unwrap();
    assert!(service.status().running);
    assert_eq!(std::process::id(), process);
    let mut measurements = None;
    for round in 0..if benchmark.is_some() { 1 } else { 2 } {
        service
            .start()
            .unwrap_or_else(|error| panic!("{error:#}\n{}", service.logs()));
        if let Some(options) = benchmark {
            measurements = Some(tun_benchmark::run(options));
        } else {
            for ipv6 in [false, true] {
                let url = if ipv6 {
                    "http://[2001:db8:2::10]/payload"
                } else {
                    "http://203.0.113.10/payload"
                };
                aerobox_for_linux::network::ensure_tls_provider();
                let response = reqwest::blocking::Client::builder()
                    .no_proxy()
                    .timeout(Duration::from_secs(4))
                    .build()
                    .unwrap()
                    .get(url)
                    .send()
                    .unwrap()
                    .text()
                    .unwrap();
                assert_eq!(response, "through-tun");
                let socket = UdpSocket::bind(if ipv6 { "[::]:0" } else { "0.0.0.0:0" }).unwrap();
                socket
                    .set_read_timeout(Some(Duration::from_secs(3)))
                    .unwrap();
                let target = if ipv6 {
                    "[2001:db8:2::10]:19123"
                } else {
                    "203.0.113.10:19123"
                };
                socket.send_to(b"test", target).unwrap();
                let mut buffer = [0; 4096];
                let n = socket.recv(&mut buffer).unwrap();
                assert_eq!(&buffer[..n], b"test");
                let dns = if ipv6 {
                    let scope = unsafe { libc::if_nametoindex(c"underlay0".as_ptr()) };
                    assert_ne!(scope, 0);
                    vec![
                        "[2001:db8:1::fe]:53".into(),
                        format!("[fe80::1%{scope}]:53"),
                    ]
                } else {
                    vec!["198.51.100.254:53".into()]
                };
                let query = tun_peer::dns_query(ipv6);
                for dns in dns {
                    let dns: std::net::SocketAddr = dns.parse().unwrap();
                    socket.send_to(&query, dns).unwrap();
                    let (n, peer) = socket.recv_from(&mut buffer).unwrap();
                    assert!(n > query.len());
                    assert_eq!(peer, dns);
                    let mut tcp = TcpStream::connect_timeout(&dns, Duration::from_secs(3)).unwrap();
                    tcp.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
                    tcp.write_all(&(query.len() as u16).to_be_bytes()).unwrap();
                    tcp.write_all(&query).unwrap();
                    let mut len = [0; 2];
                    tcp.read_exact(&mut len).unwrap();
                    assert!(usize::from(u16::from_be_bytes(len)) > query.len());
                }
            }
        }
        service.stop().unwrap();
        let output = Command::new("ip")
            .args(["link", "show", "aerobox0"])
            .output()
            .unwrap();
        assert!(!output.status.success(), "TUN left after stop");
        assert!(
            !directory
                .path()
                .join("network")
                .read_dir()
                .unwrap()
                .any(|entry| entry
                    .unwrap()
                    .path()
                    .extension()
                    .is_some_and(|extension| extension == "json"))
        );
        if benchmark.is_none() {
            println!(
                "unprivileged GUI + helper round {round}: IPv4/IPv6 TCP/UDP/DNS and cleanup passed"
            );
        }
    }
    drop(service);
    drop(helper);
    assert!(privileges::activate_test_desktop(&executable).is_err());
    drop(peer.0.stdin.take());
    assert!(peer.0.wait().unwrap().success());
    if let Some(mut measurements) = measurements {
        measurements["cleanup_passed"] = true.into();
        println!("{measurements}");
    }
}
