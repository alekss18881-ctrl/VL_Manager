#!/usr/bin/env python3
import concurrent.futures
import os
import re
import shutil
import socket
import sys
import tempfile
import time
from datetime import datetime
from pathlib import Path
from urllib.parse import parse_qsl, unquote, urlsplit
from zoneinfo import ZoneInfo
import urllib.request

SCRIPT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT_DIR))
from normalize import normalize_text
from check_singbox import check_singbox

ROOT = SCRIPT_DIR.parent
SOURCES_FILE = ROOT / "config" / "sources.txt"
SETTINGS_FILE = ROOT / "config" / "settings.txt"
OUTPUT_DIR = ROOT / "output"
MSK = ZoneInfo("Europe/Moscow")
LINK_RE = re.compile(r"(?:vless|trojan|hysteria2?|hy2)://[^\s\"'<>]+", re.IGNORECASE)
OTHER_PROTOCOLS = {"trojan", "hysteria", "hysteria2", "hy2"}

def read_settings():
    settings = {}
    if SETTINGS_FILE.exists():
        for line in SETTINGS_FILE.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if line and not line.startswith("#") and "=" in line:
                key, value = line.split("=", 1)
                settings[key.strip()] = value.strip()
    return settings

def get_int(settings, key, default):
    try:
        return int(settings.get(key, default))
    except (TypeError, ValueError):
        return default

def get_bool(settings, key, default=False):
    return settings.get(key, str(default)).lower() in {"true", "1", "yes", "on"}

def read_sources():
    if not SOURCES_FILE.exists():
        raise RuntimeError(f"Source list not found: {SOURCES_FILE}")
    sources = []
    for line in SOURCES_FILE.read_text(encoding="utf-8").splitlines():
        url = line.strip()
        if not url or url.startswith("#"):
            continue
        if not url.startswith(("http://", "https://")):
            raise RuntimeError(f"Invalid source URL: {url}")
        sources.append(url)
    if not sources:
        raise RuntimeError("No source URLs found in config/sources.txt")
    return sources

def download_source(url):
    request = urllib.request.Request(url, headers={"User-Agent": "VL_Manager/1.0"})
    with urllib.request.urlopen(request, timeout=30) as response:
        return response.read().decode("utf-8", errors="replace")

def extract_links(text):
    return LINK_RE.findall(text)

def query_dict(parsed):
    result = {}
    for key, value in parse_qsl(parsed.query, keep_blank_values=True):
        result.setdefault(key, []).append(value)
    return result

def first(query, key, default=""):
    values = query.get(key, [])
    return values[0] if values else default

def dedup_key(link):
    """Identity key based on protocol endpoint, credentials, path and all URI options."""
    try:
        parsed = urlsplit(link.strip())
        host = (parsed.hostname or "").rstrip(".").lower()
        port = parsed.port
    except ValueError:
        return ("raw", link.strip())
    if not host:
        return ("raw", link.strip())
    scheme = parsed.scheme.lower()
    default_port = 443
    if port is None:
        port = default_port
    query = tuple(sorted((key.lower(), value) for key, value in parse_qsl(parsed.query, keep_blank_values=True)))
    return (
        scheme, host, port,
        unquote(parsed.username or ""),
        unquote(parsed.password or ""),
        parsed.path,
        query,
    )

def remove_duplicates(links):
    seen, unique = set(), []
    for link in links:
        key = dedup_key(link)
        if key not in seen:
            seen.add(key)
            unique.append(link)
    return unique

def protocol_of(link):
    return urlsplit(link).scheme.lower()

def get_server_address(link):
    try:
        parsed = urlsplit(link)
        return parsed.hostname, parsed.port or 443
    except ValueError:
        return None, None

def check_tcp(link, timeout):
    host, port = get_server_address(link)
    if not host or not port:
        return False, None, "Invalid host or port"
    started = time.perf_counter()
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True, (time.perf_counter() - started) * 1000, "TCP reachable"
    except (OSError, TimeoutError) as error:
        return False, None, str(error)

def check_all_tcp(links, timeout):
    if not links:
        return []
    results = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=min(100, len(links))) as pool:
        futures = {pool.submit(check_tcp, link, timeout): link for link in links}
        for future in concurrent.futures.as_completed(futures):
            link = futures[future]
            try:
                ok, latency, reason = future.result()
            except Exception as error:
                ok, latency, reason = False, None, str(error)
            results.append((link, ok, latency, reason))
    return results

def check_all_singbox(links, timeout, binary):
    if not links:
        return []
    print(f"Starting Sing-Box HTTPS checks: {len(links)}")
    results = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=min(20, len(links))) as pool:
        futures = {pool.submit(check_singbox, link, timeout, binary): link for link in links}
        for completed, future in enumerate(concurrent.futures.as_completed(futures), 1):
            link = futures[future]
            try:
                result = future.result()
                ok, latency, reason = result[:3]
                quality = result[3] if len(result) > 3 else None
            except Exception as error:
                ok, latency, reason, quality = False, None, str(error), None
            results.append((link, ok, latency, reason, quality))
            if completed % 10 == 0 or completed == len(links):
                print(f"Sing-Box progress: {completed}/{len(links)}")
    return results

def write_lines(path, lines):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("".join(line + "\n" for line in lines), encoding="utf-8")

def write_profile_subscription(path, lines, update_time):
    update_label = datetime.strptime(update_time, "%Y-%m-%d %H:%M:%S МСК").strftime("%H:%M %d/%m/%Y")
    metadata = [
        f"#profile-title: {path.stem}",
        "#profile-update-interval: 1",
        "#support-url: https://t.me/vpnrouter1_bot",
        "#profile-web-page-url: https://github.com/ПУСТО",
        f"#announce: https://t.me/vpnrouter1_bot · {len(lines)} configs · last update: {update_label}",
        "#subscription-userinfo: upload=0; download=0; total=0; expire=0",
        "",
    ]
    write_lines(path, metadata + lines)

def write_chunked_subscriptions(directory, prefix, links, max_links, update_time, separator="_"):
    directory.mkdir(parents=True, exist_ok=True)
    first_count = min(30, max_links)
    chunks = []
    if links:
        chunks.append(links[:first_count])
        for offset in range(first_count, len(links), max_links):
            chunks.append(links[offset:offset + max_links])
    else:
        chunks.append([])
    for index, chunk in enumerate(chunks, 1):
        filename = f"{prefix}{separator}{index:02d}.txt"
        write_profile_subscription(directory / filename, chunk, update_time)
    return len(chunks)

def write_info(stage_dir, update_time, sources_total, sources_downloaded, source_errors,
               raw_vless, unique_raw_vless, normalized_vless, unique_vless,
               raw_other, unique_other, tcp_checked, tcp_passed, tcp_failed,
               singbox_vless_pass, singbox_vless_failed, hysteria_direct,
               other_pass, other_failed, gstatic_pass, cloudflare_pass,
               vless_count, other_count, vless_failed_count, other_failed_count,
               vless_files, other_files):
    lines = [
        "VL_Manager — КРАТКАЯ СТАТИСТИКА",
        "================================",
        "",
        f"Последнее обновление: {update_time}",
        f"Последняя проверка серверов: {update_time}",
        "",
        "ИСТОЧНИКИ",
        f"Настроено: {sources_total} | загружено: {sources_downloaded} | ошибок: {len(source_errors)}",
        "",
        "VLESS",
        f"Получено: {raw_vless} | уникальных до нормализации: {unique_raw_vless} | нормализовано: {normalized_vless} | уникальных после нормализации: {unique_vless}",
        f"Trojan/Hysteria: получено {raw_other} | уникальных: {unique_other}",
        "",
        "ПРОВЕРКИ",
        f"TCP (VLESS + Trojan): проверено {tcp_checked} | доступно {tcp_passed} | не прошло {tcp_failed}",
        f"Sing-Box VLESS: прошло {singbox_vless_pass} | не прошло {singbox_vless_failed}",
        f"Sing-Box Trojan: прошло {other_pass.get('trojan', 0)} | не прошло {other_failed.get('trojan', 0)}",
        f"Sing-Box Hysteria: прошло {other_pass.get('hysteria', 0)} | не прошло {other_failed.get('hysteria', 0)}",
        f"Hysteria пропущено через TCP-этап: {hysteria_direct}",
        f"Google gstatic (2xx): {gstatic_pass}",
        f"Cloudflare (HTTP 204): {cloudflare_pass}",
        "",
        "ИТОГ",
        f"Рабочих VLESS: {vless_count} | не прошло Sing-Box: {vless_failed_count}",
        f"Рабочих Trojan/Hysteria: {other_count} | не прошло Sing-Box: {other_failed_count}",
        "",
        "СОДЕРЖИМОЕ OUTPUT",
        f"output/vless/: {vless_files} подписочных файлов, {vless_count} рабочих конфигураций и 1 файл Sing-Box failed",
        f"output/trojan_hysteria/: {other_files} подписочных файлов, {other_count} рабочих конфигураций и 1 файл Sing-Box failed",
        "В failed-файлы включаются только узлы, которые прошли предварительный этап и не прошли Sing-Box.",
        "VLESS XHTTP исключается нормализатором/фильтром; нормализатор не изменялся.",
        "",
    ]
    if source_errors:
        lines.extend(["ОШИБКИ ИСТОЧНИКОВ"] + [f"{url}: {error}" for url, error in source_errors] + [""])
    (stage_dir / "INFO.txt").write_text("\n".join(lines), encoding="utf-8")

def is_slow_quality(quality):
    # Keep all Sing-Box-working nodes; latency is used for ordering, not exclusion.
    return False

def run_group(links, timeout, binary):
    results = check_all_singbox(links, timeout, binary)
    passed = [item for item in results if item[1]]
    failed = [f"{item[0]}  # SINGBOX_FAILED: {item[3]}" for item in results if not item[1]]
    passed.sort(key=lambda item: (item[2] is None, item[2] if item[2] is not None else float("inf")))
    return [item[0] for item in passed], failed, results

def main():
    settings = read_settings()
    tcp_timeout = max(1, get_int(settings, "TCP_TIMEOUT", 5))
    singbox_timeout = max(5, get_int(settings, "SINGBOX_TIMEOUT", 15))
    max_links = max(1, get_int(settings, "MAX_LINKS_PER_FILE", 50))
    singbox_enabled = get_bool(settings, "SINGBOX_VALIDATION", True)
    binary = settings.get("SINGBOX_BINARY", "sing-box")
    if not singbox_enabled:
        raise RuntimeError("SINGBOX_VALIDATION must be true: Sing-Box validation is required.")

    print("=== VL_Manager update started ===")
    sources = read_sources()
    downloaded, source_errors = [], []
    for index, url in enumerate(sources, 1):
        print(f"Downloading source {index}/{len(sources)}: {url}")
        try:
            downloaded.append(download_source(url))
            print(f"Source {index} downloaded successfully.")
        except Exception as error:
            source_errors.append((url, str(error)))
            print(f"WARNING: Source {index} failed: {error}")
    if not downloaded:
        raise RuntimeError("All sources failed to download; previous output preserved.")

    raw_vless, raw_other = [], []
    for text in downloaded:
        for link in extract_links(text):
            scheme = protocol_of(link)
            if scheme == "vless":
                raw_vless.append(link)
            elif scheme in OTHER_PROTOCOLS:
                raw_other.append(link)

    # Deduplicate immediately after extraction, before running the VLESS normalizer.
    unique_raw_vless = remove_duplicates(raw_vless)
    unique_raw_other = remove_duplicates(raw_other)
    normalized = []
    for link in unique_raw_vless:
        try:
            result = normalize_text(link)
            if result:
                normalized.extend(result)
        except Exception as error:
            print(f"WARNING: VLESS normalization failed: {error}")
    # Re-dedup normalized output because distinct source forms may normalize identically.
    unique_vless = remove_duplicates(normalized)
    unique_vless = [
        link for link in unique_vless
        if first(query_dict(urlsplit(link)), "type", "tcp").lower() != "xhttp"
    ]

    vless_tcp_results = check_all_tcp(unique_vless, tcp_timeout)
    trojan_links = [link for link in unique_raw_other if protocol_of(link) == "trojan"]
    hysteria_links = [link for link in unique_raw_other if protocol_of(link) in {"hysteria", "hysteria2", "hy2"}]
    trojan_tcp_results = check_all_tcp(trojan_links, tcp_timeout)
    tcp_pass_links = [item[0] for item in vless_tcp_results + trojan_tcp_results if item[1]]
    tcp_failed_count = sum(1 for item in vless_tcp_results + trojan_tcp_results if not item[1])
    tcp_checked_count = len(vless_tcp_results) + len(trojan_tcp_results)

    print(f"Unique VLESS before normalize: {len(unique_raw_vless)}; after normalize/dedup: {len(unique_vless)}")
    print(f"Unique Trojan: {len(trojan_links)}; unique Hysteria: {len(hysteria_links)}")
    print(f"TCP passed: {len(tcp_pass_links)} / {tcp_checked_count}; TCP failed: {tcp_failed_count}")
    print(f"Hysteria nodes bypass TCP stage: {len(hysteria_links)}")

    vless_candidates = [link for link in tcp_pass_links if protocol_of(link) == "vless"]
    trojan_candidates = [link for link in tcp_pass_links if protocol_of(link) == "trojan"]
    vless_alive, vless_failed, vless_results = run_group(vless_candidates, singbox_timeout, binary)
    trojan_alive, trojan_failed, trojan_results = run_group(trojan_candidates, singbox_timeout, binary)
    hysteria_alive, hysteria_failed, hysteria_results = run_group(hysteria_links, singbox_timeout, binary)

    other_alive = trojan_alive + hysteria_alive
    other_alive_results = [item for item in trojan_results + hysteria_results if item[1]]
    other_alive_results.sort(key=lambda item: (item[2] is None, item[2] if item[2] is not None else float("inf")))
    other_alive = [item[0] for item in other_alive_results]
    other_failed = trojan_failed + hysteria_failed

    def endpoint_counts(results):
        gstatic = cloudflare = 0
        for item in results:
            reason = item[3] or ""
            gm = re.search(r"gstatic=(\d{3})", reason)
            cm = re.search(r"cloudflare=(\d{3}|ERROR)", reason)
            gstatic += int(bool(gm and gm.group(1).startswith("2")))
            cloudflare += int(bool(cm and cm.group(1) == "204"))
        return gstatic, cloudflare

    all_results = vless_results + trojan_results + hysteria_results
    gstatic_pass, cloudflare_pass = endpoint_counts(all_results)
    vless_singbox_pass = sum(1 for item in vless_results if item[1])
    vless_singbox_failed = len(vless_failed)
    other_pass = {
        "trojan": sum(1 for item in trojan_results if item[1]),
        "hysteria": sum(1 for item in hysteria_results if item[1]),
    }
    other_failed_counts = {"trojan": len(trojan_failed), "hysteria": len(hysteria_failed)}

    if not vless_alive and not other_alive and not vless_failed and not other_failed:
        raise RuntimeError("No nodes reached Sing-Box; previous output preserved.")

    update_time = datetime.now(MSK).strftime("%Y-%m-%d %H:%M:%S МСК")
    OUTPUT_DIR.parent.mkdir(parents=True, exist_ok=True)
    stage_dir = Path(tempfile.mkdtemp(prefix="output_stage_", dir=str(OUTPUT_DIR.parent)))
    try:
        vless_dir = stage_dir / "vless"
        other_dir = stage_dir / "trojan_hysteria"
        vless_files = write_chunked_subscriptions(vless_dir, "All_Final", vless_alive, max_links, update_time)
        other_files = write_chunked_subscriptions(other_dir, "Hysteria_Trojan_", other_alive, max_links, update_time, separator="_")
        # One dedicated Sing-Box-failed file per protocol group; TCP failures are deliberately excluded.
        write_profile_subscription(vless_dir / "All_Final_Failed.txt", vless_failed, update_time)
        write_profile_subscription(other_dir / "Hysteria_Trojan_Failed.txt", other_failed, update_time)

        write_info(
            stage_dir, update_time, len(sources), len(downloaded), source_errors,
            len(raw_vless), len(unique_raw_vless), len(normalized), len(unique_vless),
            len(raw_other), len(unique_raw_other), tcp_checked_count, len(tcp_pass_links),
            tcp_failed_count, vless_singbox_pass, vless_singbox_failed, len(hysteria_links),
            other_pass, other_failed_counts, gstatic_pass, cloudflare_pass,
            len(vless_alive), len(other_alive), len(vless_failed), len(other_failed),
            vless_files, other_files,
        )
        publish_output(stage_dir)
    finally:
        if stage_dir.exists():
            shutil.rmtree(stage_dir)

    print("Output successfully updated.")
    print(f"VLESS working: {len(vless_alive)}; Sing-Box failed: {len(vless_failed)}")
    print(f"Trojan/Hysteria working: {len(other_alive)}; Sing-Box failed: {len(other_failed)}")
    summary_path = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary_path:
        with open(summary_path, "a", encoding="utf-8") as summary:
            summary.write(f"## Результаты обновления — {update_time}\n\n")
            summary.write(f"VLESS: **{len(vless_alive)}** рабочих, **{len(vless_failed)}** не прошло Sing-Box.\n\n")
            summary.write(f"Trojan/Hysteria: **{len(other_alive)}** рабочих, **{len(other_failed)}** не прошло Sing-Box.\n\n")
            summary.write(f"TCP этап (VLESS + Trojan): **{len(tcp_pass_links)}** прошло, **{tcp_failed_count}** отброшено.\n\n")
            summary.write(f"Hysteria направлено сразу в Sing-Box: **{len(hysteria_links)}**.\n")
    print("=== VL_Manager update completed ===")

def publish_output(stage_dir):
    backup_dir = OUTPUT_DIR.with_name("output_previous")
    if backup_dir.exists():
        shutil.rmtree(backup_dir)
    had_previous = OUTPUT_DIR.exists()
    try:
        if had_previous:
            OUTPUT_DIR.rename(backup_dir)
        stage_dir.rename(OUTPUT_DIR)
        if backup_dir.exists():
            shutil.rmtree(backup_dir)
    except Exception:
        if OUTPUT_DIR.exists() and backup_dir.exists():
            shutil.rmtree(OUTPUT_DIR)
        if backup_dir.exists():
            backup_dir.rename(OUTPUT_DIR)
        raise

if __name__ == "__main__":
    try:
        main()
    except Exception as error:
        print(f"UPDATE FAILED: {error}", file=sys.stderr)
        raise SystemExit(1)
