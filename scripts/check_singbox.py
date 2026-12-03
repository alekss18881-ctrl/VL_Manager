
#!/usr/bin/env python3

import json
import socket
import subprocess
import tempfile
import time
from pathlib import Path
from urllib.parse import parse_qs, unquote, urlsplit





def first(query, key, default=""):
    values = query.get(key, [])
    return values[0] if values else default


def make_config(link, socks_port):
    parsed = urlsplit(link)
    query = parse_qs(parsed.query, keep_blank_values=True)
    scheme = parsed.scheme.lower()
    host = parsed.hostname
    port = parsed.port or 443

    if not host:
        raise ValueError("Missing server host")

    security = first(query, "security", "tls" if scheme in ("trojan", "hysteria", "hysteria2", "hy2") else "none").lower()
    server_name = first(query, "sni", host)
    insecure = (first(query, "allowInsecure") or first(query, "insecure")).lower() in ("1", "true", "yes")
    fingerprint = first(query, "fp")
    alpn = [part.strip() for part in first(query, "alpn").split(",") if part.strip()]

    tls = {"enabled": security != "none", "server_name": server_name}
    if insecure:
        tls["insecure"] = True
    if fingerprint:
        tls["utls"] = {"enabled": True, "fingerprint": fingerprint}
    if alpn:
        tls["alpn"] = alpn

    if security == "reality":
        public_key = first(query, "pbk")
        if not public_key:
            raise ValueError("REALITY public key is missing")
        tls["reality"] = {
            "enabled": True,
            "public_key": public_key,
            "short_id": first(query, "sid"),
        }

    if scheme == "vless":
        uuid = parsed.username
        if not uuid:
            raise ValueError("Invalid VLESS UUID")
        outbound = {
            "type": "vless", "tag": "proxy",
            "server": host, "server_port": port, "uuid": uuid,
        }
        flow = first(query, "flow")
        if flow:
            outbound["flow"] = flow
        if tls["enabled"]:
            outbound["tls"] = tls

        transport_type = first(query, "type", "tcp").lower()
        path = first(query, "path", "/")
        host_header = first(query, "host")
        if transport_type == "ws":
            transport = {"type": "ws", "path": path}
            if host_header:
                transport["headers"] = {"Host": host_header}
            outbound["transport"] = transport
        elif transport_type == "grpc":
            outbound["transport"] = {
                "type": "grpc", "service_name": first(query, "serviceName"),
            }
        elif transport_type == "httpupgrade":
            transport = {"type": "httpupgrade", "path": path}
            if host_header:
                transport["headers"] = {"Host": host_header}
            outbound["transport"] = transport
        elif transport_type not in ("tcp", ""):
            raise ValueError(f"Unsupported VLESS transport: {transport_type}")

        if first(query, "packetEncoding") == "xudp":
            outbound["packet_encoding"] = "xudp"

    elif scheme == "trojan":
        password = unquote(parsed.username or "")
        if parsed.password:
            password += ":" + unquote(parsed.password)
        if not password:
            raise ValueError("Trojan password is missing")
        outbound = {
            "type": "trojan", "tag": "proxy",
            "server": host, "server_port": port,
            "password": password,
        }
        if tls["enabled"]:
            outbound["tls"] = tls
        transport_type = first(query, "type", "tcp").lower()
        if transport_type == "ws":
            transport = {"type": "ws", "path": first(query, "path", "/")}
            host_header = first(query, "host")
            if host_header:
                transport["headers"] = {"Host": host_header}
            outbound["transport"] = transport
        elif transport_type == "grpc":
            outbound["transport"] = {
                "type": "grpc", "service_name": first(query, "serviceName"),
            }
        elif transport_type not in ("tcp", ""):
            raise ValueError(f"Unsupported Trojan transport: {transport_type}")

    elif scheme in ("hysteria2", "hy2"):
        password = unquote(parsed.username or "")
        if parsed.password:
            password += ":" + unquote(parsed.password)
        if not password:
            raise ValueError("Hysteria2 password is missing")
        outbound = {
            "type": "hysteria2", "tag": "proxy",
            "server": host, "server_port": port,
            "password": password, "tls": tls,
        }
        obfs_type = first(query, "obfs")
        obfs_password = first(query, "obfs-password") or first(query, "obfs_password")
        if obfs_type:
            outbound["obfs"] = {"type": obfs_type, "password": obfs_password}
        for source_key, target_key in (("upmbps", "up_mbps"), ("downmbps", "down_mbps")):
            value = first(query, source_key)
            if value:
                outbound[target_key] = int(value)

    elif scheme == "hysteria":
        auth = unquote(parsed.username or "")
        if parsed.password:
            auth += ":" + unquote(parsed.password)
        if not auth:
            auth = first(query, "auth")
        if not auth:
            raise ValueError("Hysteria auth is missing")
        outbound = {
            "type": "hysteria", "tag": "proxy",
            "server": host, "server_port": port,
            "auth_str": auth, "tls": tls,
        }
        for source_key, target_key in (("upmbps", "up_mbps"), ("downmbps", "down_mbps")):
            value = first(query, source_key)
            if value:
                outbound[target_key] = int(value)
        obfs = first(query, "obfs")
        if obfs:
            outbound["obfs"] = obfs

    else:
        raise ValueError(f"Unsupported protocol: {scheme}")

    return {
        "log": {"level": "error"},
        "inbounds": [{
            "type": "socks", "tag": "socks-in",
            "listen": "127.0.0.1", "listen_port": socks_port,
        }],
        "outbounds": [outbound, {"type": "direct", "tag": "direct"}],
        "route": {"final": "proxy"},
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
                        f"CONFIG_ERROR: {reason[:300]}",
                        None,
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
                        f"PROXY_START_FAILED: {details}",
                        None,
                    )

                def probe(url, extra_args=None, max_time=None):
                    command = [
                        "curl", "--silent", "--show-error",
                        "--output", "/dev/null",
                        "--write-out", "%{http_code}|%{time_total}|%{size_download}",
                        "--connect-timeout", str(min(timeout, 8)),
                        "--max-time", str(max_time or min(timeout, 12)),
                        "--socks5-hostname", f"127.0.0.1:{socks_port}",
                    ]
                    if extra_args:
                        command.extend(extra_args)
                    command.append(url)
                    return subprocess.run(
                        command, stdout=subprocess.PIPE,
                        stderr=subprocess.PIPE, text=True,
                        timeout=(max_time or min(timeout, 12)) + 5,
                    )

                def parse_probe(result):
                    if result is None or result.returncode != 0:
                        return "ERROR", None, 0
                    parts = result.stdout.strip().split("|")
                    if len(parts) != 3:
                        return "ERROR", None, 0
                    try:
                        return parts[0], float(parts[1]) * 1000, int(float(parts[2]))
                    except (TypeError, ValueError):
                        return "ERROR", None, 0

                # Required baseline checks: both endpoints must pass.
                gstatic = probe("https://www.gstatic.com/generate_204")
                try:
                    cloudflare = probe("https://cp.cloudflare.com/generate_204")
                except subprocess.TimeoutExpired:
                    cloudflare = None

                gstatic_status, _, _ = parse_probe(gstatic)
                cloudflare_status, _, _ = parse_probe(cloudflare)
                gstatic_ok = gstatic.returncode == 0 and gstatic_status.startswith("2")
                cloudflare_ok = cloudflare_status == "204"
                status = f"gstatic={gstatic_status}, cloudflare={cloudflare_status}"

                if not gstatic_ok or not cloudflare_ok:
                    return (
                        False, None,
                        f"ENDPOINT_CHECK_FAILED: {status}; "
                        f"cloudflare_204={'yes' if cloudflare_ok else 'no'}",
                        None,
                    )

                # Quality checks are diagnostic: failures move a working node
                # to Slow_Final instead of deleting it from subscriptions.
                http_samples = []
                for url in (
                    "https://www.gstatic.com/generate_204",
                    "https://cp.cloudflare.com/generate_204",
                    "https://www.google.com/generate_204",
                ):
                    try:
                        result = probe(url)
                        code, elapsed_ms, _ = parse_probe(result)
                        http_samples.append(elapsed_ms if code.startswith("2") and elapsed_ms is not None else None)
                    except (subprocess.TimeoutExpired, OSError):
                        http_samples.append(None)

                stability_samples = []
                for _ in range(5):
                    try:
                        result = probe("https://www.gstatic.com/generate_204", max_time=min(timeout, 8))
                        code, elapsed_ms, _ = parse_probe(result)
                        stability_samples.append(elapsed_ms if code.startswith("2") and elapsed_ms is not None else None)
                    except (subprocess.TimeoutExpired, OSError):
                        stability_samples.append(None)

                dns_samples = []
                for domain in ("google.com", "cloudflare.com", "github.com"):
                    try:
                        dns_url = f"https://cloudflare-dns.com/dns-query?name={domain}&type=A"
                        result = probe(
                            dns_url,
                            extra_args=["--header", "accept: application/dns-json"],
                        )
                        code, elapsed_ms, _ = parse_probe(result)
                        dns_samples.append(elapsed_ms if code == "200" and elapsed_ms is not None else None)
                    except (subprocess.TimeoutExpired, OSError):
                        dns_samples.append(None)

                speed_mbps = None
                try:
                    speed = probe(
                        "https://speed.cloudflare.com/__down?bytes=1000000",
                        max_time=min(timeout, 20),
                    )
                    code, elapsed_ms, downloaded = parse_probe(speed)
                    if code.startswith("2") and elapsed_ms and downloaded > 0:
                        speed_mbps = (downloaded * 8) / (elapsed_ms * 1000)
                except (subprocess.TimeoutExpired, OSError):
                    pass

                valid_http = [value for value in http_samples if value is not None]
                valid_stability = [value for value in stability_samples if value is not None]
                valid_dns = [value for value in dns_samples if value is not None]
                avg_http_ms = sum(valid_http) / len(valid_http) if valid_http else None
                stability_failures = len(stability_samples) - len(valid_stability)
                jitter_ms = (
                    max(valid_stability) - min(valid_stability)
                    if len(valid_stability) >= 2 else None
                )
                quality = {
                    "http_avg_ms": avg_http_ms,
                    "http_success": len(valid_http),
                    "stability_success": len(valid_stability),
                    "stability_total": len(stability_samples),
                    "stability_failures": stability_failures,
                    "jitter_ms": jitter_ms,
                    "dns_success": len(valid_dns),
                    "dns_total": len(dns_samples),
                    "dns_avg_ms": sum(valid_dns) / len(valid_dns) if valid_dns else None,
                    "speed_mbps": speed_mbps,
                }

        # Use the measured HTTP round-trip through the proxy, not total process runtime.
        latency = quality.get("http_avg_ms")
        if latency is None:
            latency = (time.perf_counter() - started) * 1000

        return (
            True,
            latency,
            f"HTTPS_OK: {status}; cloudflare_204=yes",
            quality,
        )

    except Exception as error:
        return (
            False,
            None,
            f"SINGBOX_ERROR: {error}",
            None,
        )

    finally:
        if process is not None and process.poll() is None:
            process.terminate()

            try:
                process.wait(timeout=3)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()


