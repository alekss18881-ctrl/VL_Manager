
#!/usr/bin/env python3

import json
import socket
import subprocess
import tempfile
import time
from pathlib import Path
from urllib.parse import parse_qs, urlsplit


YOUTUBE_TEST_VIDEO = "aqz-KE-bpKQ"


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


def curl_command(socks_port, url, timeout):
    return [
        "curl",
        "--silent",
        "--show-error",
        "--location",
        "--compressed",
        "--user-agent",
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
        "AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36",
        "--connect-timeout",
        str(min(timeout, 10)),
        "--max-time",
        str(timeout),
        "--socks5-hostname",
        f"127.0.0.1:{socks_port}",
        url,
    ]


def check_youtube(socks_port, timeout):
    """
    Returns:
        (True, reason) when YouTube page and video data both work.
        (False, reason) otherwise.
    """

    try:
        # Test 1: YouTube connectivity endpoint.
        endpoint = subprocess.run(
            curl_command(
                socks_port,
                "https://www.youtube.com/generate_204",
                timeout,
            ) + [
                "--output", "/dev/null",
                "--write-out", "%{http_code}",
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=timeout + 5,
        )

        if endpoint.returncode != 0:
            return False, (
                "YOUTUBE_ENDPOINT_FAILED: "
                f"{endpoint.stderr.strip()[:200]}"
            )

        if endpoint.stdout.strip() != "204":
            return False, (
                "YOUTUBE_ENDPOINT_HTTP: "
                f"{endpoint.stdout.strip()}"
            )

        # Test 2: download a real video stream fragment.
        watch_url = (
            "https://www.youtube.com/watch?v="
            + YOUTUBE_TEST_VIDEO
        )

        page = subprocess.run(
            curl_command(socks_port, watch_url, timeout),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=timeout + 5,
        )

        if page.returncode != 0:
            return False, (
                "YOUTUBE_PAGE_FAILED: "
                f"{page.stderr.decode(errors='replace')[:200]}"
            )

        html = page.stdout.decode("utf-8", errors="replace")

        marker = "ytInitialPlayerResponse"
        marker_position = html.find(marker)

        if marker_position < 0:
            return False, "YOUTUBE_PLAYER_DATA_NOT_FOUND"

        json_start = html.find("{", marker_position)

        if json_start < 0:
            return False, "YOUTUBE_PLAYER_JSON_NOT_FOUND"

        decoder = json.JSONDecoder()

        try:
            player_data, _ = decoder.raw_decode(html[json_start:])
        except json.JSONDecodeError:
            return False, "YOUTUBE_PLAYER_JSON_INVALID"

        streaming = player_data.get("streamingData", {})

        formats = (
            streaming.get("formats", [])
            + streaming.get("adaptiveFormats", [])
        )

        video_url = ""

        for item in formats:
            candidate = item.get("url", "")

            if not candidate:
                continue

            mime_type = item.get("mimeType", "")

            if not mime_type.startswith("video/"):
                continue

            hostname = urlsplit(candidate).hostname or ""

            if (
                hostname == "googlevideo.com"
                or hostname.endswith(".googlevideo.com")
            ):
                video_url = candidate
                break

        if not video_url:
            return False, (
                "YOUTUBE_DIRECT_VIDEO_URL_NOT_FOUND"
            )

        # Download only the first 1024 bytes.
        with tempfile.TemporaryDirectory(
            prefix="vl_youtube_"
        ) as temp:
            video_path = Path(temp) / "video.part"

            download = subprocess.run(
                curl_command(socks_port, video_url, timeout) + [
                    "--range", "0-1023",
                    "--max-filesize", "1048576",
                    "--output", str(video_path),
                    "--write-out", "%{http_code}",
                ],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                timeout=timeout + 5,
            )

            if download.returncode != 0:
                return False, (
                    "YOUTUBE_VIDEO_DOWNLOAD_FAILED: "
                    f"{download.stderr.strip()[:200]}"
                )

            status = download.stdout.strip()

            if status not in ("200", "206"):
                return False, (
                    f"YOUTUBE_VIDEO_HTTP: {status}"
                )

            if not video_path.exists():
                return False, "YOUTUBE_VIDEO_EMPTY"

            size = video_path.stat().st_size

            if size <= 0:
                return False, "YOUTUBE_VIDEO_EMPTY"

        return True, (
            f"YOUTUBE_OK: HTTP 204, video data received ({size} bytes)"
        )

    except subprocess.TimeoutExpired:
        return False, "YOUTUBE_TIMEOUT"

    except Exception as error:
        return False, f"YOUTUBE_ERROR: {error}"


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
                        "NOT_TESTED",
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
                        "NOT_TESTED",
                    )

                request = subprocess.run(
                    [
                        "curl",
                        "--silent",
                        "--show-error",
                        "--output", "/dev/null",
                        "--write-out", "%{http_code}",
                        "--connect-timeout", str(min(timeout, 10)),
                        "--max-time", str(timeout),
                        "--socks5-hostname",
                        f"127.0.0.1:{socks_port}",
                        "https://www.gstatic.com/generate_204",
                    ],
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                    timeout=timeout + 5,
                )

                if request.returncode != 0:
                    reason = request.stderr.strip()

                    return (
                        False,
                        None,
                        f"HTTPS_FAILED: {reason[:300]}",
                        None,
                        "NOT_TESTED",
                    )

                status = request.stdout.strip()

                if not status.startswith("2"):
                    return (
                        False,
                        None,
                        f"HTTP_STATUS: {status}",
                        None,
                        "NOT_TESTED",
                    )

                # YouTube tests use the same running VLESS connection.
                youtube_ok, youtube_reason = check_youtube(
                    socks_port,
                    timeout,
                )

        latency = (time.perf_counter() - started) * 1000

        return (
            True,
            latency,
            f"HTTPS_OK: HTTP {status}",
            youtube_ok,
            youtube_reason,
        )

    except Exception as error:
        return (
            False,
            None,
            f"SINGBOX_ERROR: {error}",
            None,
            "NOT_TESTED",
        )

    finally:
        if process is not None and process.poll() is None:
            process.terminate()

            try:
                process.wait(timeout=3)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
