
#!/usr/bin/env python3

import json
import socket
import subprocess
import tempfile
import time
from pathlib import Path
from urllib.parse import unquote, urlsplit


YOUTUBE_TEST_VIDEO = "aqz-KE-bpKQ"
YOUTUBE_API_URL = "https://www.youtube.com/youtubei/v1/player?prettyPrint=false"
YOUTUBE_WATCH_URL = (
    "https://www.youtube.com/watch?v=" + YOUTUBE_TEST_VIDEO
)


def parse_uri_query(query_string):
    """Parse URI query values while preserving literal '+' characters."""
    query = {}

    for item in query_string.split("&"):
        if not item:
            continue

        key, separator, value = item.partition("=")
        key = unquote(key)
        value = unquote(value if separator else "")
        query.setdefault(key, []).append(value)

    return query


def first(query, key, default=""):
    values = query.get(key, [])
    return values[0] if values else default


def make_config(link, socks_port):
    parsed = urlsplit(link)
    query = parse_uri_query(parsed.query)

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


def extract_player_response(html):
    """
    Extract ytInitialPlayerResponse JSON from YouTube HTML.
    """

    marker = "ytInitialPlayerResponse"
    search_from = 0
    decoder = json.JSONDecoder()

    while True:
        marker_position = html.find(marker, search_from)

        if marker_position < 0:
            return None

        json_start = html.find("{", marker_position)

        if json_start < 0:
            return None

        try:
            data, _ = decoder.raw_decode(html[json_start:])

            if isinstance(data, dict):
                return data

        except json.JSONDecodeError:
            search_from = marker_position + len(marker)


def get_direct_video_url(player_data):
    if not isinstance(player_data, dict):
        return ""

    streaming = player_data.get("streamingData", {})

    if not isinstance(streaming, dict):
        return ""

    formats = (
        streaming.get("formats", [])
        + streaming.get("adaptiveFormats", [])
    )

    for item in formats:
        if not isinstance(item, dict):
            continue

        mime_type = item.get("mimeType", "")

        if not mime_type.startswith("video/"):
            continue

        candidate = item.get("url", "")

        if not candidate:
            continue

        try:
            hostname = (urlsplit(candidate).hostname or "").lower()
        except ValueError:
            continue

        if (
            hostname == "googlevideo.com"
            or hostname.endswith(".googlevideo.com")
        ):
            return candidate

    return ""


def get_youtube_player_api_data(socks_port, timeout):
    """
    Request YouTube player information using an Android client.

    Returns:
        (player_data, error)
    """

    payload = {
        "videoId": YOUTUBE_TEST_VIDEO,
        "context": {
            "client": {
                "clientName": "ANDROID",
                "clientVersion": "20.10.38",
                "androidSdkVersion": 30,
                "hl": "en",
                "gl": "US",
            }
        },
    }

    command = curl_command(
        socks_port,
        YOUTUBE_API_URL,
        timeout,
    ) + [
        "--header",
        "Content-Type: application/json",
        "--data-binary",
        "@-",
        "--write-out",
        "\n%{http_code}",
    ]

    try:
        response = subprocess.run(
            command,
            input=json.dumps(payload),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=timeout + 5,
        )

    except subprocess.TimeoutExpired:
        return None, "YOUTUBE_PLAYER_API_TIMEOUT"

    if response.returncode != 0:
        return None, (
            "YOUTUBE_PLAYER_API_FAILED: "
            f"{response.stderr.strip()[:200]}"
        )

    if "\n" not in response.stdout:
        return None, "YOUTUBE_PLAYER_API_INVALID_RESPONSE"

    body, status = response.stdout.rsplit("\n", 1)
    status = status.strip()

    if status != "200":
        return None, f"YOUTUBE_PLAYER_API_HTTP: {status}"

    try:
        data = json.loads(body)
    except json.JSONDecodeError:
        return None, "YOUTUBE_PLAYER_API_INVALID_JSON"

    if not isinstance(data, dict):
        return None, "YOUTUBE_PLAYER_API_INVALID_DATA"

    playability = data.get("playabilityStatus", {})
    playability_status = playability.get("status", "")

    if playability_status and playability_status != "OK":
        reason = playability.get("reason", playability_status)
        return data, (
            "YOUTUBE_PLAYABILITY_FAILED: "
            f"{str(reason)[:150]}"
        )

    return data, ""


def get_youtube_player_page_data(socks_port, timeout):
    """
    Fallback: extract player information from the regular watch page.
    """

    try:
        page = subprocess.run(
            curl_command(
                socks_port,
                YOUTUBE_WATCH_URL,
                timeout,
            ),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=timeout + 5,
        )

    except subprocess.TimeoutExpired:
        return None, "YOUTUBE_PAGE_TIMEOUT"

    if page.returncode != 0:
        return None, (
            "YOUTUBE_PAGE_FAILED: "
            f"{page.stderr.decode(errors='replace')[:200]}"
        )

    html = page.stdout.decode("utf-8", errors="replace")

    if not html:
        return None, "YOUTUBE_PAGE_EMPTY"

    player_data = extract_player_response(html)

    if not player_data:
        return None, "YOUTUBE_PLAYER_DATA_NOT_FOUND"

    return player_data, ""


def download_video_fragment(socks_port, video_url, timeout):
    """
    Download a small part of a Googlevideo stream.

    The maximum download size is limited to 1 MiB.
    """

    with tempfile.TemporaryDirectory(
        prefix="vl_youtube_"
    ) as temp:
        video_path = Path(temp) / "video.part"

        command = curl_command(
            socks_port,
            video_url,
            timeout,
        ) + [
            "--range",
            "0-1023",
            "--max-filesize",
            "1048576",
            "--output",
            str(video_path),
            "--write-out",
            "%{http_code}",
        ]

        try:
            download = subprocess.run(
                command,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                timeout=timeout + 5,
            )

        except subprocess.TimeoutExpired:
            return False, "YOUTUBE_VIDEO_DOWNLOAD_TIMEOUT"

        if download.returncode != 0:
            return False, (
                "YOUTUBE_VIDEO_DOWNLOAD_FAILED: "
                f"{download.stderr.strip()[:200]}"
            )

        status = download.stdout.strip()

        if status not in ("200", "206"):
            return False, f"YOUTUBE_VIDEO_HTTP: {status}"

        if not video_path.exists():
            return False, "YOUTUBE_VIDEO_EMPTY"

        size = video_path.stat().st_size

        if size <= 0:
            return False, "YOUTUBE_VIDEO_EMPTY"

        if size > 1048576:
            return False, "YOUTUBE_VIDEO_TOO_LARGE"

        return True, (
            f"YOUTUBE_OK: HTTP {status}, "
            f"video data received ({size} bytes)"
        )


def check_youtube(socks_port, timeout):
    """
    Returns:
        (True, reason) when YouTube and video data both work.
        (False, reason) otherwise.
    """

    try:
        # Step 1: test YouTube connectivity.
        endpoint = subprocess.run(
            curl_command(
                socks_port,
                "https://www.youtube.com/generate_204",
                timeout,
            ) + [
                "--output",
                "/dev/null",
                "--write-out",
                "%{http_code}",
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

        endpoint_status = endpoint.stdout.strip()

        if endpoint_status != "204":
            return False, (
                "YOUTUBE_ENDPOINT_HTTP: "
                f"{endpoint_status}"
            )

        # Step 2: request player information through the YouTube API.
        api_data, api_error = get_youtube_player_api_data(
            socks_port,
            timeout,
        )

        video_url = ""

        if api_data:
            video_url = get_direct_video_url(api_data)

        # Step 3: if the API did not provide a direct URL,
        # try extracting it from the normal watch page.
        page_error = ""

        if not video_url:
            page_data, page_error = get_youtube_player_page_data(
                socks_port,
                timeout,
            )

            if page_data:
                video_url = get_direct_video_url(page_data)

        if not video_url:
            details = []

            if api_error:
                details.append(f"API: {api_error}")

            if page_error:
                details.append(f"PAGE: {page_error}")

            detail_text = "; ".join(details)

            return False, (
                "YOUTUBE_DIRECT_VIDEO_URL_NOT_FOUND: "
                f"{detail_text[:250]}"
            )

        # Step 4: verify that the video URL really belongs to Googlevideo.
        hostname = (urlsplit(video_url).hostname or "").lower()

        if not (
            hostname == "googlevideo.com"
            or hostname.endswith(".googlevideo.com")
        ):
            return False, "YOUTUBE_INVALID_VIDEO_HOST"

        # Step 5: request actual video data.
        return download_video_fragment(
            socks_port,
            video_url,
            timeout,
        )

    except subprocess.TimeoutExpired:
        return False, "YOUTUBE_TIMEOUT"

    except Exception as error:
        return False, f"YOUTUBE_ERROR: {str(error)[:200]}"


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

                # Every probe is mandatory and is repeated to reduce
                # the chance that a transient response admits an unstable node.
                probes = (
                    ("gstatic", "https://www.gstatic.com/generate_204", "204"),
                    ("google", "https://www.google.com/generate_204", "204"),
                    ("cloudflare", "https://www.cloudflare.com/cdn-cgi/trace", "200"),
                )
                attempts_per_probe = 2
                probe_results = []

                for probe_name, probe_url, expected_status in probes:
                    for attempt in range(1, attempts_per_probe + 1):
                        request = subprocess.run(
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
                                probe_url,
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
                                f"HTTPS_FAILED_{probe_name.upper()}_"
                                f"{attempt}: {reason[:250]}",
                                None,
                                "NOT_TESTED",
                            )

                        status = request.stdout.strip()
                        if status != expected_status:
                            return (
                                False,
                                None,
                                f"HTTP_STATUS_{probe_name.upper()}_"
                                f"{attempt}: expected {expected_status}, "
                                f"got {status or 'EMPTY'}",
                                None,
                                "NOT_TESTED",
                            )

                        probe_results.append(
                            f"{probe_name}={status}({attempt}/{attempts_per_probe})"
                        )

        latency = (time.perf_counter() - started) * 1000

        return (
            True,
            latency,
            "HTTPS_OK: " + ", ".join(probe_results),
            None,
            "NOT_TESTED",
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


def check_youtube_link(link, timeout=15, binary="sing-box"):
    """Run the independent YouTube test through a fresh Sing-Box proxy."""
    process = None

    try:
        socks_port = get_free_port()
        config = make_config(link, socks_port)

        with tempfile.TemporaryDirectory(prefix="vl_youtube_singbox_") as temp:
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
                    reason = (validation.stderr or validation.stdout).strip()
                    return False, f"CONFIG_ERROR: {reason[:300]}"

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
                    return False, f"PROXY_START_FAILED: {details}"

                return check_youtube(socks_port, timeout)

    except Exception as error:
        return False, f"YOUTUBE_SINGBOX_ERROR: {str(error)[:200]}"

    finally:
        if process is not None and process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=3)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
