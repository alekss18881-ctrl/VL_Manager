#!/usr/bin/env python3
"""Run a second-stage real-traffic check on output/vless/youtube_alive.txt."""

import concurrent.futures
import json
import os
import subprocess
import tempfile
import time
from pathlib import Path

from check_singbox import get_free_port, make_config, wait_for_proxy


ROOT = Path(__file__).resolve().parent.parent
VLESS_DIR = ROOT / "output" / "vless"
INPUT_FILE = VLESS_DIR / "youtube_alive.txt"
OK_FILE = VLESS_DIR / "traffic_ok.txt"
FAILED_FILE = VLESS_DIR / "traffic_failed.txt"

DNS_URL = "https://dns.google/resolve?name=example.com&type=A"
HTTPS_TESTS = (
    ("gstatic", "https://www.gstatic.com/generate_204"),
    ("cloudflare", "https://cp.cloudflare.com/generate_204"),
    ("microsoft", "https://www.microsoft.com/favicon.ico"),
)
DOWNLOAD_URL = "https://speed.cloudflare.com/__down?bytes=1048576"
DOWNLOAD_BYTES = 1024 * 1024
MAX_DOWNLOAD_BYTES = 2 * 1024 * 1024


def read_candidates():
    if not INPUT_FILE.exists():
        raise RuntimeError(f"Input file not found: {INPUT_FILE}")

    links = []
    for line in INPUT_FILE.read_text(encoding="utf-8").splitlines():
        value = line.strip()
        if value and not value.startswith("#"):
            links.append(value)
    return list(dict.fromkeys(links))


def curl_request(port, url, timeout, output=None):
    command = [
        "curl", "--silent", "--show-error", "--location",
        "--connect-timeout", str(min(timeout, 10)),
        "--max-time", str(timeout),
        "--socks5-hostname", f"127.0.0.1:{port}",
        "--user-agent", "VL_Manager-Traffic-Check/1.0",
        "--write-out", "\\n%{http_code}",
    ]
    if output is not None:
        command += ["--max-filesize", str(MAX_DOWNLOAD_BYTES), "--output", str(output)]
    else:
        command += ["--max-filesize", "65536"]
    command.append(url)

    result = subprocess.run(
        command, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        text=True, timeout=timeout + 5,
    )
    if result.returncode != 0:
        detail = result.stderr.strip().replace("\\n", " ")[:180]
        raise RuntimeError(f"CURL_ERROR: {detail or result.returncode}")

    if "\\n" not in result.stdout:
        raise RuntimeError("INVALID_HTTP_RESPONSE")
    body, status_text = result.stdout.rsplit("\\n", 1)
    try:
        status = int(status_text.strip())
    except ValueError:
        raise RuntimeError(f"INVALID_HTTP_STATUS: {status_text[:40]}")
    return body, status


def retry_request(port, url, timeout, output=None, attempts=2):
    last_error = "UNKNOWN"
    for attempt in range(attempts):
        try:
            return curl_request(port, url, timeout, output)
        except Exception as error:
            last_error = str(error)
            if attempt + 1 < attempts:
                time.sleep(0.5)
    raise RuntimeError(last_error)


def check_dns(port):
    body, status = retry_request(port, DNS_URL, 12)
    if status != 200:
        raise RuntimeError(f"DNS_HTTP_{status}")
    try:
        data = json.loads(body)
    except json.JSONDecodeError:
        raise RuntimeError("DNS_INVALID_JSON")
    if data.get("Status") != 0 or not data.get("Answer"):
        raise RuntimeError(f"DNS_LOOKUP_FAILED: status={data.get('Status')}")
    return True


def check_https_sites(port):
    passed = []
    failed = []
    for name, url in HTTPS_TESTS:
        try:
            _, status = retry_request(port, url, 12)
            if 200 <= status < 400:
                passed.append(name)
            else:
                failed.append(f"{name}=HTTP_{status}")
        except Exception as error:
            failed.append(f"{name}={str(error).split(':', 1)[0]}")
    if len(passed) < 2:
        raise RuntimeError(
            f"HTTPS_SITES_FAILED: passed={len(passed)}/3; "
            + ",".join(failed)
        )
    return passed


def check_download(port):
    with tempfile.TemporaryDirectory(prefix="vl_traffic_") as temp:
        target = Path(temp) / "probe.bin"
        started = time.perf_counter()
        _, status = retry_request(
            port, DOWNLOAD_URL, 30, output=target, attempts=2
        )
        elapsed = max(time.perf_counter() - started, 0.001)
        if status != 200:
            raise RuntimeError(f"DOWNLOAD_HTTP_{status}")
        if not target.exists():
            raise RuntimeError("DOWNLOAD_EMPTY")
        size = target.stat().st_size
        if size < DOWNLOAD_BYTES:
            raise RuntimeError(f"DOWNLOAD_TOO_SMALL: {size} bytes")
        speed_mbps = (size * 8) / elapsed / 1_000_000
        return size, speed_mbps


def check_one(link, timeout, binary):
    process = None
    try:
        port = get_free_port()
        config = make_config(link, port)

        with tempfile.TemporaryDirectory(prefix="vl_traffic_singbox_") as temp:
            config_path = Path(temp) / "config.json"
            config_path.write_text(
                json.dumps(config, ensure_ascii=False), encoding="utf-8"
            )

            validation = subprocess.run(
                [binary, "check", "-c", str(config_path)],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                text=True, timeout=10,
            )
            if validation.returncode != 0:
                detail = (validation.stderr or validation.stdout).strip()[:180]
                raise RuntimeError(f"SINGBOX_CONFIG: {detail}")

            with open(os.devnull, "w", encoding="utf-8") as log_file:
                process = subprocess.Popen(
                    [binary, "run", "-c", str(config_path)],
                    stdout=log_file, stderr=subprocess.STDOUT,
                )
                if not wait_for_proxy(port, process, timeout=8):
                    raise RuntimeError("PROXY_START_FAILED")

                check_dns(port)
                sites = check_https_sites(port)
                size, speed = check_download(port)

                return (
                    True,
                    f"TRAFFIC_OK: DNS_OK; HTTPS={'+'.join(sites)}; "
                    f"DOWNLOAD={size}B; SPEED={speed:.2f}Mbps",
                )
    except Exception as error:
        reason = str(error).replace("\\n", " ")[:300]
        return False, f"TRAFFIC_FAILED: {reason}"
    finally:
        if process is not None and process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=3)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()


def main():
    timeout = max(10, int(os.environ.get("TRAFFIC_TIMEOUT", "20")))
    binary = os.environ.get("SINGBOX_BINARY", "sing-box")
    candidates = read_candidates()
    print(f"Starting real-traffic checks for youtube_alive.txt: {len(candidates)}")

    ok_lines = []
    failed_lines = []
    workers = min(10, max(1, len(candidates)))

    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as executor:
        futures = {
            executor.submit(check_one, link, timeout, binary): link
            for link in candidates
        }
        for number, future in enumerate(concurrent.futures.as_completed(futures), 1):
            link = futures[future]
            try:
                ok, detail = future.result()
            except Exception as error:
                ok, detail = False, f"TRAFFIC_FAILED: {str(error)[:250]}"

            if ok:
                ok_lines.append(link)
                print(f"[{number}/{len(candidates)}] OK {detail}")
            else:
                failed_lines.append(f"{link}  # {detail}")
                print(f"[{number}/{len(candidates)}] FAILED {detail}")

    VLESS_DIR.mkdir(parents=True, exist_ok=True)
    OK_FILE.write_text(
        "".join(line + "\\n" for line in ok_lines), encoding="utf-8"
    )
    FAILED_FILE.write_text(
        "".join(line + "\\n" for line in failed_lines), encoding="utf-8"
    )

    print(
        f"Traffic check completed: OK={len(ok_lines)}, "
        f"FAILED={len(failed_lines)}, TOTAL={len(candidates)}"
    )


if __name__ == "__main__":
    main()
