#!/usr/bin/env python3

import concurrent.futures
import os
import re
import shutil
import socket
import sys
import tempfile
import time
from collections import Counter
from datetime import datetime, timezone, timedelta
from pathlib import Path
from urllib.parse import parse_qs, urlsplit
import urllib.request


SCRIPT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT_DIR))

from normalize import normalize_text
from check_singbox import check_singbox, check_youtube_singbox


ROOT = SCRIPT_DIR.parent
SOURCES_FILE = ROOT / "config" / "sources.txt"
SETTINGS_FILE = ROOT / "config" / "settings.txt"
OUTPUT_DIR = ROOT / "output"

LINK_RE = re.compile(
    r"(?:vless|trojan|hysteria2?|hysteria)://[^\s\"'<>]+",
    re.IGNORECASE,
)

OTHER_PROTOCOLS = {"trojan", "hysteria", "hysteria2"}


def read_settings():
    settings = {}

    if not SETTINGS_FILE.exists():
        return settings

    for line in SETTINGS_FILE.read_text(encoding="utf-8").splitlines():
        line = line.strip()

        if not line or line.startswith("#") or "=" not in line:
            continue

        key, value = line.split("=", 1)
        settings[key.strip()] = value.strip()

    return settings


def get_int(settings, key, default):
    try:
        return int(settings.get(key, default))
    except (TypeError, ValueError):
        return default


def get_bool(settings, key, default=False):
    value = settings.get(key, str(default)).lower()
    return value in {"true", "1", "yes", "on"}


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
    request = urllib.request.Request(
        url,
        headers={"User-Agent": "VL_Manager/1.0"},
    )

    with urllib.request.urlopen(request, timeout=30) as response:
        content = response.read()

    return content.decode("utf-8", errors="replace")


def extract_links(text):
    return LINK_RE.findall(text)


def get_query(parsed):
    return parse_qs(parsed.query, keep_blank_values=True)


def first(query, key):
    values = query.get(key, [])
    return values[0] if values else ""


def dedup_key(link):
    parsed = urlsplit(link)
    query = get_query(parsed)

    if "@" not in parsed.netloc:
        return link

    uuid = parsed.netloc.rsplit("@", 1)[0].lower()

    try:
        host = (parsed.hostname or "").rstrip(".").lower()
        port = parsed.port or 443
    except ValueError:
        return link

    fields = (
        uuid,
        host,
        str(port),
        first(query, "security").lower(),
        first(query, "type").lower(),
        first(query, "sni").lower(),
        first(query, "pbk"),
        first(query, "sid"),
        first(query, "serviceName"),
        first(query, "path"),
        first(query, "flow"),
        first(query, "host"),
        first(query, "alpn").lower(),
        first(query, "fp").lower(),
    )

    return fields


def is_russian_server(link):
    """Classify Russian-labelled VLESS nodes using URI metadata."""
    from urllib.parse import unquote
    parsed = urlsplit(link)
    query = get_query(parsed)
    metadata = " ".join([
        unquote(parsed.fragment or ""), unquote(parsed.netloc or ""),
        unquote(parsed.path or ""),
        " ".join(unquote(value) for values in query.values() for value in values),
    ]).casefold()
    patterns = (
        r"(?<![a-z0-9])vk(?![a-z0-9])",
        r"(?<![a-z0-9])beeline(?![a-z0-9])",
        r"(?<![a-z0-9])ya(?![a-z0-9])",
        r"yandex|яндекс|russia|russian|россия|российск|росс|рф|🇷🇺",
        r"(?<![a-z0-9])ru(?![a-z0-9])",
        r"москва|санкт.?петербург|спб|казань|екатеринбург|новосибирск",
        r"мтс|мегафон|ростелеком|теле2|tele2|tinkoff|тинькофф",
    )
    return any(re.search(pattern, metadata, re.IGNORECASE) for pattern in patterns)


def remove_duplicates(links):
    seen = set()
    unique = []

    for link in links:
        key = dedup_key(link)

        if key in seen:
            continue

        seen.add(key)
        unique.append(link)

    return unique


def get_server_address(link):
    parsed = urlsplit(link)

    try:
        host = parsed.hostname
        port = parsed.port or 443
    except ValueError:
        return None, None

    return host, port


def check_tcp(link, timeout):
    host, port = get_server_address(link)

    if not host or not port:
        return False, None, "Invalid host or port"

    started = time.perf_counter()

    try:
        with socket.create_connection((host, port), timeout=timeout):
            latency_ms = (time.perf_counter() - started) * 1000
            return True, latency_ms, "TCP reachable"

    except (OSError, TimeoutError) as error:
        return False, None, str(error)


def check_all(links, timeout):
    results = []

    workers = min(100, max(1, len(links)))

    with concurrent.futures.ThreadPoolExecutor(
        max_workers=workers
    ) as executor:
        futures = {
            executor.submit(check_tcp, link, timeout): link
            for link in links
        }

        for future in concurrent.futures.as_completed(futures):
            link = futures[future]

            try:
                ok, latency, reason = future.result()
            except Exception as error:
                ok, latency, reason = False, None, str(error)

            results.append((link, ok, latency, reason))

    return results


def check_all_singbox(links, timeout, binary):
    results = []

    workers = min(20, max(1, len(links)))

    print(
        f"Starting Sing-Box HTTPS and YouTube checks: {len(links)}"
    )

    with concurrent.futures.ThreadPoolExecutor(
        max_workers=workers
    ) as executor:
        futures = {
            executor.submit(
                check_singbox,
                link,
                timeout,
                binary,
            ): link
            for link in links
        }

        completed = 0

        for future in concurrent.futures.as_completed(futures):
            link = futures[future]
            completed += 1

            try:
                (
                    ok,
                    latency,
                    reason,
                    youtube_ok,
                    youtube_reason,
                ) = future.result()

            except Exception as error:
                ok = False
                latency = None
                reason = str(error)
                youtube_ok = None
                youtube_reason = "NOT_TESTED"

            results.append((
                link,
                ok,
                latency,
                reason,
                youtube_ok,
                youtube_reason,
            ))

            if completed % 10 == 0 or completed == len(links):
                print(
                    f"Sing-Box progress: {completed}/{len(links)}"
                )

    return results


def check_all_youtube(links, timeout, binary):
    results = []
    workers = min(20, max(1, len(links)))
    print(f"Starting YouTube checks from All_Final_*.txt: {len(links)}")
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as executor:
        futures = {
            executor.submit(check_youtube_singbox, link, timeout, binary): link
            for link in links
        }
        completed = 0
        for future in concurrent.futures.as_completed(futures):
            link = futures[future]
            completed += 1
            try:
                ok, reason = future.result()
            except Exception as error:
                ok, reason = False, str(error)
            results.append((link, ok, reason))
            if completed % 10 == 0 or completed == len(links):
                print(f"YouTube progress: {completed}/{len(links)}")
    return results


def youtube_failure_code(reason):
    """
    Convert detailed YouTube error text into a short statistics code.
    """

    if not reason:
        return "UNKNOWN"

    return reason.split(":", 1)[0].strip() or "UNKNOWN"


def write_lines(path, lines):
    path.parent.mkdir(parents=True, exist_ok=True)

    with path.open("w", encoding="utf-8") as file:
        for line in lines:
            file.write(line + "\n")

def write_profile_subscription(path, lines, update_time):
    """Write a client-ready subscription with standard profile metadata."""
    update_label = datetime.strptime(
        update_time, "%Y-%m-%d %H:%M:%S МСК"
    ).strftime("%H:%M %d/%m/%Y")
    metadata = [
        f"#profile-title: {path.stem} https://t.me/vpnrouter1_bot",
        "#profile-update-interval: 1",
        "#support-url: https://t.me/vpnrouter1_bot",
        "#profile-web-page-url: https://github.com/ПУСТО",
        f"#announce: t.me/ПУСТО · {len(lines)} configs · last update: {update_label}",
        "#subscription-userinfo: upload=0; download=0; total=0; expire=0",
        "",
    ]
    write_lines(path, metadata + lines)


def write_subscription(path, lines, update_time):
    """Write a subscription whose displayed title matches its filename."""
    metadata = [
        f"#profile-title: {path.stem}",
        "#profile-update-interval: 1",
        f"# Last update: {update_time}",
        "",
    ]
    write_lines(path, metadata + lines)


def build_info(
    update_time,
    sources_total,
    sources_downloaded,
    source_errors,
    raw_vless_count,
    other_count,
    normalized_count,
    unique_count,
    tcp_alive_count,
    tcp_failed_count,
    singbox_enabled,
    singbox_alive_count,
    singbox_failed_count,
    gstatic_pass_count,
    cloudflare_204_count,
    both_endpoints_pass_count,
    gstatic_only_count,
    cloudflare_only_count,
    neither_endpoint_pass_count,
    youtube_checked_count,
    youtube_alive_count,
    youtube_failed_count,
    youtube_failure_reasons,
    alive_count,
    failed_count,
):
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
        f"Получено: {raw_vless_count} | нормализовано: {normalized_count} | уникальных: {unique_count}",
        f"Другие протоколы (Trojan/Hysteria): {other_count}",
        "",
        "ПРОВЕРКИ",
        f"TCP доступно: {tcp_alive_count} | не прошло: {tcp_failed_count}",
        f"Sing-Box HTTPS: прошло {singbox_alive_count} | не прошло {singbox_failed_count} | проверка {'включена' if singbox_enabled else 'выключена'}",
        f"Google gstatic (2xx): {gstatic_pass_count}",
        f"Cloudflare (HTTP 204): {cloudflare_204_count}",
        f"Оба endpoint прошли: {both_endpoints_pass_count}",
        f"Только Google: {gstatic_only_count} | только Cloudflare: {cloudflare_only_count} | оба не прошли: {neither_endpoint_pass_count}",
        f"YouTube: проверено {youtube_checked_count} | работает {youtube_alive_count} | не работает {youtube_failed_count}",
        "",
        "ИТОГ",
        f"Рабочих VLESS: {alive_count} | нерабочих: {failed_count}",
        "",
    ]
    return "\n".join(lines)


def write_final_files(vless_dir, alive, max_links, update_time):
    vless_dir.mkdir(parents=True, exist_ok=True)
    first_file_links = min(30, max_links)
    write_profile_subscription(vless_dir / "All_Final_01.txt", alive[:first_file_links], update_time)
    for index in range(first_file_links, len(alive), max_links):
        part_number = 2 + (index - first_file_links) // max_links
        write_profile_subscription(
            vless_dir / f"All_Final_{part_number:02d}.txt",
            alive[index:index + max_links],
            update_time,
        )


def write_russian_final_files(russia_dir, alive, max_links, update_time):
    """Write Russian subscription files with the requested client metadata."""
    russia_dir.mkdir(parents=True, exist_ok=True)
    first_file_links = min(30, max_links)
    update_label = datetime.strptime(
        update_time, "%Y-%m-%d %H:%M:%S МСК"
    ).strftime("%H:%M %d/%m/%Y")

    def write_russian_subscription(path, links):
        metadata = [
            f"#profile-title: {path.stem} https://t.me/vpnrouter1_bot",
            "#profile-update-interval: 1",
            "#support-url: https://t.me/vpnrouter1_bot",
            "#profile-web-page-url: https://github.com/ПУСТО",
            f"#announce: t.me/ПУСТО · {len(links)} configs · last update: {update_label}",
            "#subscription-userinfo: upload=0; download=0; total=0; expire=0",
            "",
        ]
        write_lines(path, metadata + links)

    write_russian_subscription(
        russia_dir / "RUS_Final_01.txt",
        alive[:first_file_links],
    )
    for index in range(first_file_links, len(alive), max_links):
        part_number = 2 + (index - first_file_links) // max_links
        write_russian_subscription(
            russia_dir / f"RUS_Final_{part_number:02d}.txt",
            alive[index:index + max_links],
        )


def read_final_files(vless_dir):
    links = []
    for path in sorted(vless_dir.glob("All_Final_*.txt")):
        for line in path.read_text(encoding="utf-8").splitlines():
            value = line.strip()
            if value and not value.startswith("#") and value.lower().startswith("vless://"):
                links.append(value)
    return links


def build_output(
    stage_dir,
    alive,
    youtube_alive,
    failed,
    russian_alive,
    russian_failed,
    other_links,
    max_links,
    info_text,
    update_time,
):
    vless_dir = stage_dir / "vless"
    other_dir = stage_dir / "trojan_hysteria"
    russia_dir = stage_dir / "russia"

    vless_dir.mkdir(parents=True, exist_ok=True)
    other_dir.mkdir(parents=True, exist_ok=True)
    russia_dir.mkdir(parents=True, exist_ok=True)

    write_subscription(vless_dir / "all.txt", alive, update_time)
    write_subscription(vless_dir / "alive.txt", alive, update_time)
    write_subscription(vless_dir / "failed.txt", failed, update_time)

    write_final_files(vless_dir, alive, max_links, update_time)

    # YouTube-capable VLESS files follow the same 30-then-50 layout.
    first_file_links = min(30, max_links)
    write_profile_subscription(
        vless_dir / "YouTube_Alive_01.txt",
        youtube_alive[:first_file_links],
        update_time,
    )

    for index in range(first_file_links, len(youtube_alive), max_links):
        part_number = 2 + (index - first_file_links) // max_links
        part = youtube_alive[index:index + max_links]
        filename = f"YouTube_Alive_{part_number:02d}.txt"
        write_profile_subscription(vless_dir / filename, part, update_time)

    write_subscription(russia_dir / "alive.txt", russian_alive, update_time)
    write_subscription(russia_dir / "failed.txt", russian_failed, update_time)
    write_russian_final_files(russia_dir, russian_alive, max_links, update_time)

    write_profile_subscription(
        other_dir / "Hysteria_Trojan__01.txt",
        other_links,
        update_time,
    )

    vless_files = sorted(vless_dir.glob("*.txt"))
    other_files = sorted(other_dir.glob("*.txt"))
    russia_files = sorted(russia_dir.glob("*.txt"))
    folder_lines = [
        "",
        "СОДЕРЖИМОЕ ПАПОК OUTPUT",
        f"output/vless/: файлов {len(vless_files)}",
        f"  alive.txt: {len(alive)} рабочих ссылок",
        f"  failed.txt: {len(failed)} нерабочих ссылок",
        f"  All_Final_*.txt: {len(alive)} ссылок в разбивке для подписки",
        f"  YouTube_Alive_*.txt: {len(youtube_alive)} ссылок с доступом к YouTube",
        f"output/russia/: файлов {len(russia_files)}",
        f"  alive.txt: {len(russian_alive)} рабочих российских ссылок",
        f"  failed.txt: {len(russian_failed)} не прошедших проверку",
        f"  RUS_Final_*.txt: {len(russian_alive)} российских ссылок",
        "  YouTube: проверка не выполняется",
        f"output/trojan_hysteria/: файлов {len(other_files)}",
        f"  Hysteria_Trojan__01.txt: {len(other_links)} ссылок",
        "",
    ]
    info_path = stage_dir / "INFO.txt"
    info_path.write_text(info_text + "\n".join(folder_lines), encoding="utf-8")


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


def main():
    settings = read_settings()

    timeout = max(1, get_int(settings, "TCP_TIMEOUT", 5))
    singbox_timeout = max(
        5, get_int(settings, "SINGBOX_TIMEOUT", 15)
    )
    max_links = max(
        1, get_int(settings, "MAX_LINKS_PER_FILE", 50)
    )
    sort_by_latency = get_bool(
        settings, "SORT_BY_LATENCY", True
    )
    singbox_enabled = get_bool(
        settings, "SINGBOX_VALIDATION", True
    )
    singbox_binary = settings.get(
        "SINGBOX_BINARY", "sing-box"
    )

    print("=== VL_Manager update started ===")
    print(f"Sing-Box validation enabled: {singbox_enabled}")

    sources = read_sources()
    print(f"Sources configured: {len(sources)}")

    downloaded_texts = []
    source_errors = []

    for number, url in enumerate(sources, start=1):
        print(
            f"Downloading source {number}/{len(sources)}: {url}"
        )

        try:
            text = download_source(url)
            downloaded_texts.append(text)
            print(f"Source {number} downloaded successfully.")

        except Exception as error:
            source_errors.append((url, str(error)))
            print(f"WARNING: Source {number} failed: {error}")

    sources_downloaded = len(downloaded_texts)

    print(
        f"Sources downloaded successfully: "
        f"{sources_downloaded}/{len(sources)}"
    )

    if sources_downloaded == 0:
        raise RuntimeError(
            "All sources failed to download. "
            "Previous output files will be preserved."
        )

    raw_vless = []
    other_links = []

    for text in downloaded_texts:
        for link in extract_links(text):
            protocol = link.split("://", 1)[0].lower()

            if protocol == "vless":
                raw_vless.append(link)
            elif protocol in OTHER_PROTOCOLS:
                other_links.append(link)

    print(f"VLESS links found: {len(raw_vless)}")
    print(f"Trojan/Hysteria links found: {len(other_links)}")

    normalized = []

    for link in raw_vless:
        result = normalize_text(link)

        if result:
            normalized.extend(result)

    print(f"VLESS links normalized: {len(normalized)}")

    unique = remove_duplicates(normalized)
    russian_unique = [link for link in unique if is_russian_server(link)]
    regular_unique = [link for link in unique if not is_russian_server(link)]
    print(f"Unique VLESS links: {len(unique)}")
    print(f"Russian-labelled VLESS links separated: {len(russian_unique)}")
    print(f"Regular VLESS links: {len(regular_unique)}")

    print("Starting TCP checks for regular VLESS...")
    checked = check_all(regular_unique, timeout)

    tcp_alive = [
        item for item in checked if item[1]
    ]

    tcp_failed = [
        item for item in checked if not item[1]
    ]

    print(f"TCP reachable: {len(tcp_alive)}")
    print(f"TCP failed: {len(tcp_failed)}")

    failed = [
        f"{item[0]}  # TCP_FAILED: {item[3]}"
        for item in tcp_failed
    ]

    singbox_alive_count = 0
    singbox_failed_count = 0

    gstatic_pass_count = 0
    cloudflare_204_count = 0
    both_endpoints_pass_count = 0
    gstatic_only_count = 0
    cloudflare_only_count = 0
    neither_endpoint_pass_count = 0

    youtube_checked_count = 0
    youtube_alive_count = 0
    youtube_failed_count = 0

    youtube_alive = []
    youtube_failure_reasons = Counter()

    if singbox_enabled:
        tcp_links = [item[0] for item in tcp_alive]

        singbox_results = check_all_singbox(
            tcp_links,
            singbox_timeout,
            singbox_binary,
        )

        singbox_alive = [
            item for item in singbox_results if item[1]
        ]

        singbox_failed = [
            item for item in singbox_results if not item[1]
        ]

        singbox_alive_count = len(singbox_alive)
        singbox_failed_count = len(singbox_failed)

        # Endpoint comparison is derived from the probe details returned
        # by check_singbox. Gstatic passes on any 2xx; Cloudflare on HTTP 204.
        for result in singbox_results:
            reason = result[3] or ""
            gstatic_match = re.search(r"gstatic=(\d{3})", reason)
            cloudflare_match = re.search(r"cloudflare=(\d{3}|ERROR)", reason)
            gstatic_ok = bool(
                gstatic_match and gstatic_match.group(1).startswith("2")
            )
            cloudflare_ok = bool(
                cloudflare_match and cloudflare_match.group(1) == "204"
            )
            gstatic_pass_count += int(gstatic_ok)
            cloudflare_204_count += int(cloudflare_ok)
            both_endpoints_pass_count += int(gstatic_ok and cloudflare_ok)
            gstatic_only_count += int(gstatic_ok and not cloudflare_ok)
            cloudflare_only_count += int(cloudflare_ok and not gstatic_ok)
            neither_endpoint_pass_count += int(not gstatic_ok and not cloudflare_ok)

        print("Endpoint comparison:")
        print(f"  gstatic passed (2xx): {gstatic_pass_count}")
        print(f"  Cloudflare HTTP 204: {cloudflare_204_count}")
        print(f"  Both passed: {both_endpoints_pass_count}")
        print(f"  Only gstatic passed: {gstatic_only_count}")
        print(f"  Only Cloudflare passed: {cloudflare_only_count}")
        print(f"  Neither passed: {neither_endpoint_pass_count}")

        alive_results = []

        tcp_latency = {
            item[0]: item[2]
            for item in tcp_alive
        }

        for item in singbox_alive:
            link = item[0]

            alive_results.append(
                (link, True, tcp_latency.get(link), item[3])
            )

        failed.extend(
            f"{item[0]}  # SINGBOX_FAILED: {item[3]}"
            for item in singbox_failed
        )

        print(f"Sing-Box HTTPS working: {singbox_alive_count}")
        print(f"Sing-Box HTTPS failed: {singbox_failed_count}")

    else:
        print(
            "WARNING: Sing-Box validation is disabled. "
            "Only TCP checks will be used."
        )

        alive_results = tcp_alive

    if sort_by_latency:
        alive_results.sort(
            key=lambda item: (
                item[2] is None,
                item[2] if item[2] is not None else float("inf"),
            )
        )

    alive = [item[0] for item in alive_results]

    print(f"Final working VLESS links: {len(alive)}")
    print(f"Total failed VLESS links: {len(failed)}")

    # Russian servers are validated separately; YouTube is never run for them.
    russian_checked = check_all(russian_unique, timeout)
    russian_tcp_alive = [item for item in russian_checked if item[1]]
    russian_failed = [f"{item[0]}  # TCP_FAILED: {item[3]}" for item in russian_checked if not item[1]]
    russian_alive_results = []
    if singbox_enabled and russian_tcp_alive:
        russian_singbox_results = check_all_singbox([item[0] for item in russian_tcp_alive], singbox_timeout, singbox_binary)
        russian_latency = {item[0]: item[2] for item in russian_tcp_alive}
        for item in russian_singbox_results:
            if item[1]:
                russian_alive_results.append((item[0], True, russian_latency.get(item[0]), item[3]))
            else:
                russian_failed.append(f"{item[0]}  # SINGBOX_FAILED: {item[3]}")
    elif not singbox_enabled:
        russian_alive_results = russian_tcp_alive
    if sort_by_latency:
        russian_alive_results.sort(key=lambda item: (item[2] is None, item[2] if item[2] is not None else float("inf")))
    russian_alive = [item[0] for item in russian_alive_results]
    print(f"Russian servers: {len(russian_unique)} found, {len(russian_alive)} working, {len(russian_failed)} failed")

    if not alive and not russian_alive:
        raise RuntimeError(
            "No working VLESS servers found. "
            "Previous output files will be preserved."
        )

    update_time = datetime.now(timezone.utc).astimezone(
        timezone(timedelta(hours=3))
    ).strftime("%Y-%m-%d %H:%M:%S МСК")

    OUTPUT_DIR.parent.mkdir(parents=True, exist_ok=True)

    stage_dir = Path(
        tempfile.mkdtemp(
            prefix="output_stage_",
            dir=str(OUTPUT_DIR.parent),
        )
    )

    try:
        vless_stage_dir = stage_dir / "vless"
        write_subscription(vless_stage_dir / "all.txt", alive, update_time)
        write_subscription(vless_stage_dir / "alive.txt", alive, update_time)
        write_subscription(vless_stage_dir / "failed.txt", failed, update_time)
        write_final_files(vless_stage_dir, alive, max_links, update_time)

        # Read actual VLESS links back from All_Final_*.txt; no other list feeds YouTube.
        final_links = read_final_files(vless_stage_dir)
        if singbox_enabled and final_links:
            youtube_results = check_all_youtube(
                final_links, singbox_timeout, singbox_binary
            )
            youtube_checked_count = len(youtube_results)
            for link, youtube_ok, youtube_reason in youtube_results:
                if youtube_ok:
                    youtube_alive.append(link)
                else:
                    youtube_failure_reasons[
                        youtube_failure_code(youtube_reason)
                    ] += 1
            youtube_set = set(youtube_alive)
            youtube_alive = [link for link in final_links if link in youtube_set]
            youtube_alive_count = len(youtube_alive)
            youtube_failed_count = youtube_checked_count - youtube_alive_count

        print(f"YouTube checks performed from final files: {youtube_checked_count}")
        print(f"YouTube working: {youtube_alive_count}")
        print(f"YouTube failed: {youtube_failed_count}")
        if youtube_failure_reasons:
            print("YouTube failure reasons:")
            for reason, count in youtube_failure_reasons.most_common():
                print(f"  {reason}: {count}")

        info_text = build_info(
            update_time=update_time,
            sources_total=len(sources),
            sources_downloaded=sources_downloaded,
            source_errors=source_errors,
            raw_vless_count=len(raw_vless),
            other_count=len(other_links),
            normalized_count=len(normalized),
            unique_count=len(unique),
            tcp_alive_count=len(tcp_alive),
            tcp_failed_count=len(tcp_failed),
            singbox_enabled=singbox_enabled,
            singbox_alive_count=singbox_alive_count,
            singbox_failed_count=singbox_failed_count,
            gstatic_pass_count=gstatic_pass_count,
            cloudflare_204_count=cloudflare_204_count,
            both_endpoints_pass_count=both_endpoints_pass_count,
            gstatic_only_count=gstatic_only_count,
            cloudflare_only_count=cloudflare_only_count,
            neither_endpoint_pass_count=neither_endpoint_pass_count,
            youtube_checked_count=youtube_checked_count,
            youtube_alive_count=youtube_alive_count,
            youtube_failed_count=youtube_failed_count,
            youtube_failure_reasons=youtube_failure_reasons,
            alive_count=len(alive),
            failed_count=len(failed),
        )

        info_text += (
            "\nРОССИЙСКИЕ VLESS (ОТДЕЛЬНАЯ КАТЕГОРИЯ)\n"
            f"Найдено: {len(russian_unique)} | TCP доступно: {len(russian_tcp_alive)} | "
            f"рабочих после Sing-Box: {len(russian_alive)} | не прошло: {len(russian_failed)}\n"
            "YouTube: проверка не выполняется\n"
        )

        build_output(
            stage_dir,
            alive,
            youtube_alive,
            failed,
            russian_alive,
            russian_failed,
            sorted(set(other_links)),
            max_links,
            info_text,
            update_time,
        )
        publish_output(stage_dir)

    finally:
        if stage_dir.exists():
            shutil.rmtree(stage_dir)

    print("Output successfully updated.")
    print(f"Working VLESS links: {len(alive)}")
    print(f"YouTube-capable VLESS links: {len(youtube_alive)}")
    print(f"Russian VLESS links (YouTube not tested): {len(russian_alive)}")
    print("Information file created: output/INFO.txt")

    # GitHub Actions renders this Markdown in the workflow run Summary tab.
    summary_path = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary_path:
        with open(summary_path, "a", encoding="utf-8") as summary:
            summary.write(f"## Результаты обновления — {update_time}\n\n")
            summary.write(f"Рабочих VLESS: **{len(alive)}** | нерабочих: **{len(failed)}**\n\n")
            summary.write("## Google / Cloudflare\n\n")
            summary.write("| Показатель | Количество |\n|---|---:|\n")
            summary.write(f"| Google gstatic (2xx) | {gstatic_pass_count} |\n")
            summary.write(f"| Cloudflare (HTTP 204) | {cloudflare_204_count} |\n")
            summary.write(f"| Оба прошли | {both_endpoints_pass_count} |\n")
            summary.write(f"| Только Google | {gstatic_only_count} |\n")
            summary.write(f"| Только Cloudflare | {cloudflare_only_count} |\n")
            summary.write(f"| Оба не прошли | {neither_endpoint_pass_count} |\n")

    if source_errors:
        print(
            "WARNING: Update completed with "
            "some unavailable sources."
        )
    else:
        print("All sources downloaded successfully.")

    print("=== VL_Manager update completed ===")


if __name__ == "__main__":
    try:
        main()
    except Exception as error:
        print(f"UPDATE FAILED: {error}", file=sys.stderr)
        raise SystemExit(1)
