
#!/usr/bin/env python3

import json
import socket
import subprocess
import tempfile
import time
from pathlib import Path
from urllib.parse import parse_qs, urlsplit





def first(query, key, default=""):
    values = query.get(key, [])
    return values[0] if values else default


def make_config(link, socks_port):
    parsed = urlsplit(link)
    query = parse_qs(parsed.query, keep_blank_values=True)

    host = parsed.hostname
    port = parsed.port or 443
    uuid = parsed.username

    if not host or not uuid:
        raise ValueError("Invalid VLESS address or UUID")

    security = first(query, "security", "none").lower()
    transport_type = first(query, "type", "tcp").lower()

    outbound = {
        "type": "vless",
        "tag": "proxy",
        "server": host,
        "server_port": port,
        "uuid": uuid,
    }

    flow = first(query, "flow")
    if flow:
        outbound["flow"] = flow

    if security in ("tls", "reality"):
        tls = {
            "enabled": True,
            "server_name": first(query, "sni", host),
        }

        insecure = first(query, "allowInsecure").lower()
        if insecure in ("1", "true", "yes"):
            tls["insecure"] = True

        fingerprint = first(query, "fp")
        if fingerprint:
            tls["utls"] = {
                "enabled": True,
                "fingerprint": fingerprint,
            }

        alpn = first(query, "alpn")
        if alpn:
            tls["alpn"] = [
                item.strip() for item in alpn.split(",") if item.strip()
            ]

        if security == "reality":
            public_key = first(query, "pbk")
            if not public_key:
                raise ValueError("REALITY public key is missing")

            tls["reality"] = {
                "enabled": True,
                "public_key": public_key,
                "short_id": first(query, "sid"),
            }

        outbound["tls"] = tls

    path = first(query, "path", "/")
    host_header = first(query, "host")

    if transport_type == "ws":
        transport = {
            "type": "ws",
            "path": path,
        }

        if host_header:
            transport["headers"] = {"Host": host_header}

        outbound["transport"] = transport

    elif transport_type == "grpc":
        outbound["transport"] = {
            "type": "grpc",
            "service_name": first(query, "serviceName"),
        }

    elif transport_type == "httpupgrade":
        transport = {
            "type": "httpupgrade",
            "path": path,
        }

        if host_header:
            transport["headers"] = {"Host": host_header}

        outbound["transport"] = transport

    elif transport_type not in ("tcp", ""):
        raise ValueError(f"Unsupported transport: {transport_type}")

    packet_encoding = first(query, "packetEncoding")
    if packet_encoding == "xudp":
        outbound["packet_encoding"] = "xudp"

    return {
        "log": {"level": "error"},
        "inbounds": [{
            "type": "socks",
            "tag": "socks-in",
            "listen": "127.0.0.1",
            "listen_port": socks_port,
        }],
        "outbounds": [
            outbound,
            {"type": "direct", "tag": "direct"},
        ],
        "route": {
            "final": "proxy",
        },
    }


def get_free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def wait_for_proxy(port, process, timeout=5):
    deadline = time.monotonic() + timeout

    while time.monotonic() < deadline:
        if process.poll() is not None:
            return False

        try:
            with socket.create_connection(
                ("127.0.0.1", port), timeout=0.3
            ):
                return True
        except OSError:
            time.sleep(0.1)

    return False


def check_singbox(link, timeout=15, binary="sing-box"):
    started = time.perf_counter()
    process = None

    try:
        socks_port = get_free_port()
        config = make_config(link, socks_port)

        with tempfile.TemporaryDirectory(
            prefix="vl_singbox_"
        ) as temp:
            config_path = Path(temp) / "config.json"
            log_path = Path(temp) / "sing-box.log"

            config_path.write_text(
                json.dumps(config, ensure_ascii=False),
                encoding="utf-8",
            )

            with log_path.open("w", encoding="utf-8") as log_file:
                validation = subprocess.run(
                    [binary, "check", "-c", str(config_path)],
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                    timeout=10,
                )

                if validation.returncode != 0:
                    reason = (
                        validation.stderr or validation.stdout
                    ).strip()

                    return (
                        False,
                        None,
                        f"CONFIG_ERROR: {reason[:300]}"
                    )

                process = subprocess.Popen(
                    [binary, "run", "-c", str(config_path)],
                    stdout=log_file,
                    stderr=subprocess.STDOUT,
                )

                if not wait_for_proxy(socks_port, process):
                    log_file.flush()

                    details = log_path.read_text(
                        encoding="utf-8",
                        errors="replace",
                    )[-500:]

                    return (
                        False,
                        None,
                        f"PROXY_START_FAILED: {details}"
                    )

                def probe(url):
                    return subprocess.run(
                        [
                            "curl",
                            "--silent",
                            "--show-error",
                            "--output",
                            "/dev/null",
                            "--write-out",
                            "%{http_code}",
                            "--connect-timeout",
                            str(min(timeout, 10)),
                            "--max-time",
                            str(timeout),
                            "--socks5-hostname",
                            f"127.0.0.1:{socks_port}",
                            url,
                        ],
                        stdout=subprocess.PIPE,
                        stderr=subprocess.PIPE,
                        text=True,
                        timeout=timeout + 5,
                    )

                # Both endpoints are required for a VLESS link to be accepted.
                gstatic = probe("https://www.gstatic.com/generate_204")

                try:
                    cloudflare = probe(
                        "https://cp.cloudflare.com/generate_204"
                    )
                except subprocess.TimeoutExpired:
                    cloudflare = None

                gstatic_status = (
                    gstatic.stdout.strip()
                    if gstatic.returncode == 0
                    else "ERROR"
                )
                cloudflare_status = (
                    cloudflare.stdout.strip()
                    if cloudflare is not None and cloudflare.returncode == 0
                    else "ERROR"
                )

                gstatic_ok = (
                    gstatic.returncode == 0
                    and gstatic_status.startswith("2")
                )
                cloudflare_ok = cloudflare_status == "204"
                status = (
                    f"gstatic={gstatic_status}, "
                    f"cloudflare={cloudflare_status}"
                )

                if not gstatic_ok or not cloudflare_ok:
                    return (
                        False,
                        None,
                        f"ENDPOINT_CHECK_FAILED: {status}; "
                        f"cloudflare_204={'yes' if cloudflare_ok else 'no'}"
                    )

        latency = (time.perf_counter() - started) * 1000

        return (
            True,
            latency,
            f"HTTPS_OK: {status}; cloudflare_204=yes"
        )

    except Exception as error:
        return (
            False,
            None,
            f"SINGBOX_ERROR: {error}"
        )

    finally:
        if process is not None and process.poll() is None:
            process.terminate()

            try:
                process.wait(timeout=3)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()


