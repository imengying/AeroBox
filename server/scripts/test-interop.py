"""Exercise the packaged CLI and real TCP/UDP traffic against independent clients."""

import base64
import contextlib
import json
import os
from pathlib import Path
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time
import uuid


HOST = "127.0.0.1"
PAYLOAD = os.urandom(257)
TCP_PAYLOAD = os.urandom(131103)
METHODS = [
    "2022-blake3-aes-128-gcm",
    "2022-blake3-aes-256-gcm",
    "2022-blake3-chacha20-poly1305",
]


def echo(sock, datagram=False, tls=None):
    if datagram:
        while True:
            data, addr = sock.recvfrom(4096)
            sock.sendto(data, addr)
    else:
        while True:
            client, _ = sock.accept()
            if tls is not None:
                client = tls.wrap_socket(client, server_side=True)
            with client:
                while data := client.recv(4096):
                    client.sendall(data)


def exact(sock, size):
    data = bytearray()
    while len(data) < size:
        part = sock.recv(size - len(data))
        if not part:
            raise EOFError("unexpected EOF from SOCKS peer")
        data.extend(part)
    return bytes(data)


def address(port, domain=False, host=HOST):
    if domain:
        return b"\x03\x09localhost" + struct.pack("!H", port)
    if ":" in host:
        return (
            b"\x04" + socket.inet_pton(socket.AF_INET6, host) + struct.pack("!H", port)
        )
    return b"\x01" + socket.inet_aton(host) + struct.pack("!H", port)


def exchange(port, target, udp, domain=False, payload=PAYLOAD, tls=None, host=HOST):
    with socket.create_connection((HOST, port), timeout=3) as control:
        control.sendall(b"\x05\x01\x00")
        assert exact(control, 2) == b"\x05\x00"
        command = 3 if udp else 1
        control.sendall(
            bytes([5, command, 0])
            + address(0 if udp else target, domain=domain, host=host)
        )
        header = exact(control, 4)
        assert header[0] == 5 and header[2] == 0, header
        if header[1] != 0:
            raise ConnectionError(f"SOCKS request rejected with status {header[1]}")
        size = {1: 4, 4: 16}[header[3]]
        exact(control, size)
        relay = int.from_bytes(exact(control, 2), "big")
        if udp:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                sock.settimeout(4)
                sock.sendto(
                    bytes(3) + address(target, domain=domain, host=host) + payload,
                    (HOST, relay),
                )
                response = sock.recv(4096)
                expected = bytes(3) + address(target, host=host) + payload
                if domain:
                    assert response in [
                        expected,
                        bytes(3) + address(target, host="::1") + payload,
                        bytes(3) + address(target, domain=True) + payload,
                    ]
                else:
                    assert response == expected
        elif tls is not None:
            with tls.wrap_socket(control, server_hostname="localhost") as secure:
                assert secure.version() == "TLSv1.3"
                secure.sendall(TCP_PAYLOAD)
                assert exact(secure, len(TCP_PAYLOAD)) == TCP_PAYLOAD
        else:
            control.sendall(TCP_PAYLOAD)
            assert exact(control, len(TCP_PAYLOAD)) == TCP_PAYLOAD


@contextlib.contextmanager
def running(args, config, directory, ready_port):
    path = directory / (Path(args[0]).name + ".json")
    path.write_text(json.dumps(config))
    with tempfile.TemporaryFile() as log:
        proc = subprocess.Popen(
            [*args, str(path)], stdout=log, stderr=subprocess.STDOUT
        )
        try:
            for _ in range(120):
                if proc.poll() is not None:
                    log.seek(0)
                    raise RuntimeError(log.read().decode(errors="replace"))
                try:
                    with socket.create_connection((HOST, ready_port), timeout=0.2):
                        break
                except ConnectionRefusedError:
                    time.sleep(0.05)
            else:
                raise TimeoutError(f"{args[0]} did not bind its listener")
            yield
            if proc.poll() is not None:
                raise RuntimeError(
                    f"{args[0]} exited unexpectedly with {proc.returncode}"
                )
        except Exception:
            log.seek(0)
            print(log.read().decode(errors="replace")[-2000:], file=sys.stderr)
            raise
        finally:
            if proc.poll() is None:
                proc.terminate()
                try:
                    status = proc.wait(5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()
                    raise
                if (
                    status
                    and args[1] == "run"
                    and Path(args[0]).name == "aerobox-server"
                ):
                    raise RuntimeError(f"server shutdown exited with {status}")


def test(server, sing, xray, directory):
    def generate(kind):
        return subprocess.check_output([server, "generate", kind], text=True).strip()

    def port():
        # Keep allocations distinct even after sockets are released for the child.
        while True:
            with socket.socket() as sock:
                sock.bind((HOST, 0))
                candidate = sock.getsockname()[1]
                if candidate not in ports:
                    ports.add(candidate)
                    return candidate

    ports = set()
    cert = directory / "cert.pem"
    subprocess.run(
        [
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:P-256",
            "-nodes",
            "-days",
            "1",
            "-subj",
            "/CN=localhost",
            "-addext",
            "subjectAltName=DNS:localhost",
            "-out",
            str(cert),
            "-keyout",
            str(directory / "key.pem"),
        ],
        check=True,
        stderr=subprocess.DEVNULL,
    )
    examples = Path(__file__).resolve().parents[1]
    vless, ss_example = json.loads((examples / "config.example.json").read_text())["inbounds"]
    (tsubasa_example,) = json.loads((examples / "tsubasa.example.json").read_text())["inbounds"]
    user_id = generate("uuid")
    other_id = str(uuid.uuid5(uuid.NAMESPACE_DNS, "aerobox-interop.local"))
    vless.update(
        listen_port=port(),
        tls={
            "enabled": True,
            "certificate_path": "cert.pem",
            "key_path": "key.pem",
            "alpn": ["h2", "http/1.1"],
        },
    )
    vless["users"] = [
        {"name": name, "uuid": identity, "flow": "xtls-rprx-vision"}
        for name, identity in [("first", user_id), ("second", other_id)]
    ]
    credentials = dict(
        line.split(": ", 1) for line in generate("vless-encryption").splitlines()
    )
    encrypted = dict(
        vless, tag="encrypted", listen_port=port(), decryption=credentials["decryption"]
    )
    del encrypted["tls"]
    plain = dict(
        vless,
        tag="plain",
        listen_port=port(),
        users=[
            {"uuid": user_id},
            {"uuid": other_id},
        ],
    )
    del plain["tls"]
    inbounds = [vless, encrypted, plain]
    outbounds = [
        dict(
            type="vless",
            tag="vision",
            server=HOST,
            server_port=vless["listen_port"],
            uuid=user_id,
            flow="xtls-rprx-vision",
            tls=dict(
                enabled=True,
                server_name="localhost",
                certificate_path=str(cert),
                alpn=["h2", "http/1.1"],
            ),
        )
    ]
    outbounds.extend(
        [
            dict(outbounds[0], tag="vision-second", uuid=other_id),
            dict(
                type="vless",
                tag="plain",
                server=HOST,
                server_port=plain["listen_port"],
                uuid=other_id,
            ),
        ]
    )
    inline = dict(
        vless,
        tag="inline-tls",
        listen_port=port(),
        tls={
            "enabled": True,
            "server_name": "localhost",
            "certificate": cert.read_text().splitlines(),
            "key": (directory / "key.pem").read_text(),
        },
    )
    inbounds.append(inline)
    outbounds.append(
        dict(outbounds[0], tag="inline-tls", server_port=inline["listen_port"])
    )
    reality_keys = dict(
        line.split(": ", 1) for line in generate("reality-keypair").splitlines()
    )
    reality = dict(
        vless,
        tag="reality",
        listen_port=port(),
        tls={
            "enabled": True,
            "server_name": "LOCALHOST",
            "reality": {
                "enabled": True,
                "private_key": reality_keys["private_key"],
                "short_id": ["1223344556677889"],
                "handshake": {"server": HOST, "server_port": vless["listen_port"]},
                "max_time_difference": "1m",
            },
        },
    )
    inbounds.append(reality)
    outbounds.append(
        dict(
            outbounds[0],
            tag="reality",
            server_port=reality["listen_port"],
            uuid=other_id,
            tls={
                "enabled": True,
                "server_name": "localhost",
                "utls": {"enabled": True, "fingerprint": "chrome"},
                "reality": {
                    "enabled": True,
                    "public_key": reality_keys["public_key"],
                    "short_id": "1223344556677889",
                },
            },
        )
    )
    rejected = [dict(outbounds[0], tag="wrong-uuid", uuid=generate("uuid"))]
    for i, method in enumerate(METHODS):
        key = generate("ss2022-128" if i == 0 else "ss2022-256")
        tag = f"ss-{i}"
        inbound = dict(
            ss_example, tag=tag, method=method, listen_port=port(), password=key
        )
        if i == 1:
            user_key = generate("ss2022-256")
            inbound["users"] = [
                {"name": "first", "password": generate("ss2022-256")},
                {"name": "phone", "password": user_key},
            ]
            key += ":" + user_key
        inbounds.append(inbound)
        outbounds.append(
            dict(
                type="shadowsocks",
                tag=tag,
                server=HOST,
                server_port=inbound["listen_port"],
                method=method,
                password=key,
            )
        )
        rejected.append(
            dict(
                outbounds[-1],
                tag=f"wrong-ss-{i}",
                password=(inbound["password"] + ":" if i == 1 else "")
                + generate("ss2022-128" if i == 0 else "ss2022-256"),
            )
        )
    for mode in ["tcp", "udp"]:
        mode_in = dict(inbounds[-1], tag=f"ss-{mode}", listen_port=port(), network=mode)
        inbounds.append(mode_in)
        outbounds.append(
            dict(outbounds[-1], tag=f"ss-{mode}", server_port=mode_in["listen_port"])
        )
    # A TCP VLESS listener and a UDP SS listener can share an address and port.
    inbounds[-1]["listen_port"] = plain["listen_port"]
    outbounds[-1]["server_port"] = plain["listen_port"]
    for base_tag in ["plain", "ss-0"]:
        base_in = next(item for item in inbounds if item["tag"] == base_tag)
        base_out = next(item for item in outbounds if item["tag"] == base_tag)
        tag = base_tag + "-ipv6"
        ipv6_in = dict(base_in, tag=tag, listen="::1", listen_port=port())
        inbounds.append(ipv6_in)
        outbounds.append(
            dict(base_out, tag=tag, server="::1", server_port=ipv6_in["listen_port"])
        )
    valid_count = len(outbounds)
    outbounds.extend(rejected)
    ss_last = inbounds[-1]
    tsubasa_in = dict(
        tsubasa_example,
        listen_port=port(),
        password=generate("tsubasa-password"),
    )
    tsubasa_quic = {
        "type": "tsubasa",
        "tag": "tsubasa-with-site",
        "listen": HOST,
        "listen_port": port(),
        "password": generate("tsubasa-password"),
        "look_site": "www.bing.com:443",
        "max_rate": "100M",
    }
    config_path = directory / "check.json"
    config_path.write_text(json.dumps({"inbounds": [*inbounds, tsubasa_in, tsubasa_quic]}))
    subprocess.run([server, "check", "-c", config_path], check=True)
    invalid_key = base64.b64encode(b"bad").decode()
    invalid_cases = [
        dict(ss_last, password=invalid_key),
        tsubasa_example,
        dict(tsubasa_in, listen_port=invalid_key),
        dict(tsubasa_in, listen_ports=[0]),
        dict(tsubasa_in, listen_ports=list(range(1, 66))),
        dict(tsubasa_in, users=[dict(name="duplicate", password=tsubasa_in["password"])]),
        dict(tsubasa_in, obfs=True),
        dict(tsubasa_in, look="quic"),
        dict(tsubasa_in, look_site="invalid-no-port"),
        dict(tsubasa_quic, max_rate="0M"),
        dict(tsubasa_quic, max_rate="fast"),
        dict(vless, transport={"type": "ws"}),
        dict(vless, users=[vless["users"][0]] * 2),
        dict(vless, users=[vless["users"][0], {"uuid": other_id}]),
        dict(vless, tls={"enabled": False}),
        dict(vless, tls=dict(vless["tls"], server_name="invalid hostname")),
        dict(vless, tls=dict(vless["tls"], alpn=[""])),
        dict(vless, tls=dict(vless["tls"], alpn=["x" * 256])),
        dict(vless, tls=dict(vless["tls"], alpn=["x" * 255] * 256)),
        dict(inline, tls=dict(inline["tls"], certificate_path="cert.pem")),
        dict(inline, tls=dict(inline["tls"], key_path="key.pem")),
        dict(inline, tls=dict(inline["tls"], certificate=[])),
        dict(inline, tls=dict(inline["tls"], key="")),
        dict(inline, tls=dict(inline["tls"], key=cert.read_text())),
        dict(inline, tls=dict(inline["tls"], enabled=False)),
        dict(reality, tls=dict(reality["tls"], certificate=cert.read_text())),
        dict(
            reality,
            tls=dict(
                reality["tls"],
                reality=dict(
                    reality["tls"]["reality"],
                    handshake={"server": "*", "server_port": 443},
                ),
            ),
        ),
        dict(ss_last, method="aes-128-gcm"),
        dict(ss_last, network="quic"),
    ]
    for value in ["-1s", "1us", "forever"]:
        invalid_cases.append(
            dict(
                reality,
                tls=dict(
                    reality["tls"],
                    reality=dict(reality["tls"]["reality"], max_time_difference=value),
                ),
            )
        )
    for invalid in invalid_cases:
        config_path.write_text(json.dumps({"inbounds": [invalid]}))
        result = subprocess.run(
            [server, "check", "-c", config_path], capture_output=True
        )
        assert result.returncode and invalid_key.encode() not in result.stderr

    # Different protocols may share a port, overlapping sockets may not.
    for a, b in [
        (HOST, "0.0.0.0"),
        ("::1", "::"),
        (HOST, "::"),
        (HOST, "::ffff:127.0.0.1"),
    ]:
        config_path.write_text(
            json.dumps(
                {
                    "inbounds": [
                        dict(plain, listen=a),
                        dict(plain, listen=b, tag="conflict"),
                    ]
                }
            )
        )
        result = subprocess.run(
            [server, "check", "-c", config_path], capture_output=True
        )
        assert result.returncode, f"overlapping listeners accepted: {a}, {b}"
    config_path.write_text(
        json.dumps(
            {
                "inbounds": [
                    dict(plain, listen=HOST),
                    dict(plain, listen="::1", tag="ipv6"),
                ]
            }
        )
    )
    subprocess.run([server, "check", "-c", config_path], check=True)
    for field in ["outbounds", "dns", "route", "experimental"]:
        config_path.write_text(json.dumps({"inbounds": [plain], field: {}}))
        result = subprocess.run(
            [server, "check", "-c", config_path], capture_output=True
        )
        assert result.returncode, f"client-only root field accepted: {field}"
    config_path.write_text(json.dumps({"inbounds": [{"type": "tun"}]}))
    assert subprocess.run(
        [server, "check", "-c", config_path], capture_output=True
    ).returncode

    socks = [
        dict(type="socks", tag="in-" + out["tag"], listen=HOST, listen_port=port())
        for out in outbounds
    ]
    rules = [
        dict(inbound=[sock["tag"]], action="route", outbound=out["tag"])
        for sock, out in zip(socks, outbounds)
    ]
    sing_config = {"inbounds": socks, "outbounds": outbounds, "route": {"rules": rules}}
    xports = [port(), port()]
    xconfig = {
        "inbounds": [
            {
                "protocol": "socks",
                "listen": HOST,
                "port": p,
                "tag": f"in-{i}",
                "settings": {"udp": True},
            }
            for i, p in enumerate(xports)
        ],
        "outbounds": [
            {
                "protocol": "vless",
                "tag": f"out-{i}",
                "settings": {
                    "vnext": [
                        {
                            "address": HOST,
                            "port": encrypted["listen_port"],
                            "users": [
                                {
                                    "id": identity,
                                    "flow": "xtls-rprx-vision",
                                    "encryption": credentials["encryption"],
                                }
                            ],
                        }
                    ]
                },
            }
            for i, identity in enumerate([user_id, other_id])
        ],
        "routing": {
            "rules": [
                {"type": "field", "inboundTag": [f"in-{i}"], "outboundTag": f"out-{i}"}
                for i in range(2)
            ]
        },
    }
    with contextlib.ExitStack() as stack:
        targets = []
        for datagram in [False, True]:
            sock = stack.enter_context(
                socket.socket(
                    socket.AF_INET,
                    socket.SOCK_DGRAM if datagram else socket.SOCK_STREAM,
                )
            )
            sock.bind((HOST, 0))
            if not datagram:
                sock.listen()
            threading.Thread(target=echo, args=(sock, datagram), daemon=True).start()
            targets.append(sock.getsockname()[1])
            if datagram:
                # localhost may resolve to ::1 first. Serve the same UDP target
                # on both loopbacks so the fixture doesn't assume DNS ordering.
                loopback6 = stack.enter_context(
                    socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
                )
                loopback6.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
                loopback6.bind(("::1", targets[-1]))
                threading.Thread(
                    target=echo, args=(loopback6, True), daemon=True
                ).start()
        ipv6_targets = []
        for datagram in [False, True]:
            sock = stack.enter_context(
                socket.socket(
                    socket.AF_INET6,
                    socket.SOCK_DGRAM if datagram else socket.SOCK_STREAM,
                )
            )
            sock.bind(("::1", 0))
            if not datagram:
                sock.listen()
            threading.Thread(target=echo, args=(sock, datagram), daemon=True).start()
            ipv6_targets.append(sock.getsockname()[1])
        tls_server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls_server.load_cert_chain(cert, directory / "key.pem")
        tls_client = ssl.create_default_context(cafile=str(cert))
        tls_client.minimum_version = ssl.TLSVersion.TLSv1_3
        tls_origin = stack.enter_context(socket.socket())
        tls_origin.bind((HOST, 0))
        tls_origin.listen()
        threading.Thread(
            target=echo, args=(tls_origin, False, tls_server), daemon=True
        ).start()
        stack.enter_context(
            running(
                [server, "run", "--allow-loopback", "-c"],
                {"inbounds": inbounds},
                directory,
                vless["listen_port"],
            )
        )
        stack.enter_context(
            running(
                [sing, "run", "-c"], sing_config, directory, socks[0]["listen_port"]
            )
        )
        stack.enter_context(
            running([xray, "run", "-config"], xconfig, directory, xports[0])
        )
        for i, sock in enumerate(socks[:valid_count]):
            tag = outbounds[i]["tag"]
            if tag != "ss-udp":
                exchange(sock["listen_port"], targets[0], False)
            if tag != "ss-tcp":
                exchange(sock["listen_port"], targets[1], True)
                if tag.startswith("ss-"):
                    exchange(sock["listen_port"], targets[1], True, payload=b"")
            if tag in ["plain", "ss-0"]:
                exchange(sock["listen_port"], targets[0], False, domain=True)
                exchange(sock["listen_port"], targets[1], True, domain=True)
            if tag.endswith("-ipv6"):
                exchange(sock["listen_port"], ipv6_targets[0], False, host="::1")
                exchange(sock["listen_port"], ipv6_targets[1], True, host="::1")
                if tag.startswith("ss-"):
                    exchange(
                        sock["listen_port"],
                        ipv6_targets[1],
                        True,
                        host="::1",
                        payload=b"",
                    )
            if tag in ["vision", "reality", "inline-tls"]:
                exchange(
                    sock["listen_port"],
                    tls_origin.getsockname()[1],
                    False,
                    tls=tls_client,
                )
            print(tag, "OK", flush=True)
        for xport in xports:
            exchange(xport, targets[0], False)
            exchange(xport, targets[1], True)
            exchange(xport, tls_origin.getsockname()[1], False, tls=tls_client)
        print("VLESS Encryption + Vision, two users, TCP + UDP OK", flush=True)
        for sock in socks[valid_count:]:
            try:
                exchange(sock["listen_port"], targets[0], False)
            except (EOFError, ConnectionError, TimeoutError):
                pass
            else:
                raise AssertionError(f"incorrect credential accepted for {sock['tag']}")
        print("invalid UUID and SS2022 keys rejected", flush=True)
        # Check mode is safe to run while the service owns its listen ports.
        config_path.write_text(json.dumps({"inbounds": inbounds}))
        subprocess.run([server, "check", "-c", config_path], check=True, timeout=10)
        # A partial start must exit and release the SS listeners it reserved first.
        partial = dict(
            next(item for item in inbounds if item["tag"] == "ss-tcp"),
            listen_port=port(),
        )
        config_path.write_text(json.dumps({"inbounds": [partial, vless]}))
        result = subprocess.run(
            [server, "run", "-c", config_path], capture_output=True, timeout=10
        )
        assert result.returncode != 0
        with socket.socket() as released:
            released.bind((HOST, partial["listen_port"]))
        print("startup rollback OK", flush=True)


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp:
        test(*(str(Path(arg).resolve()) for arg in sys.argv[1:]), Path(tmp))
