
#!/usr/bin/env python3
"""
VLESS link normalizer.

Port of the rules from the supplied /usr/bin/normalize.sh.
Input: plain-text files containing VLESS links.
Output: normalized VLESS links, one per line.
"""

import argparse
import re
import sys
from urllib.parse import (
    quote,
    quote_plus,
    urlsplit,
    unquote,
)

UUID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-"
    r"[0-9a-fA-F]{4}-"
    r"[0-9a-fA-F]{4}-"
    r"[0-9a-fA-F]{4}-"
    r"[0-9a-fA-F]{12}$"
)

LINK_RE = re.compile(r"vless://[^\s\"'<>]+")

ALLOWED_FP = {
    "chrome", "firefox", "safari", "ios", "android",
    "edge", "360", "random", "randomized",
}

ALLOWED_ALPN = {"h2", "http/1.1", "h3"}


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
    """Return the first value of a query parameter."""
    values = query.get(key, [])
    return values[0] if values else default


def clean_tag(tag):
    """Keep only the tag characters accepted by the original rules."""
    return re.sub(r"[^A-Za-z0-9._-]", "", tag or "")


def normalize_path(path):
    if not path:
        return ""

    # Decode one additional level to fix double-encoded paths.
    path = unquote(path)

    # Unsafe paths are reset to "/".
    lowered = path.lower()
    if "?" in path or "=" in path or "%3f" in lowered or "%3d" in lowered:
        return "/"

    # Keep exactly one leading slash for WS/HTTP upgrade paths.
    return "/" + path.lstrip("/")

def normalize_alpn(value):
    """Keep only supported ALPN values, in their original order."""
    if not value:
        return ""

    result = []
    for item in value.split(","):
        item = item.strip().lower()
        if item in ALLOWED_ALPN and item not in result:
            result.append(item)

    return ",".join(result)


def normalize_link(link):
    """Normalize one VLESS link. Return an empty string if rejected."""
    link = link.strip().rstrip("),;]}")
    if not link.lower().startswith("vless://"):
        return ""

    try:
        parsed = urlsplit(link)

        # UUID is the username portion of the authority.
        if "@" not in parsed.netloc:
            return ""

        raw_uuid = parsed.netloc.rsplit("@", 1)[0]
        if not UUID_RE.fullmatch(raw_uuid):
            return ""

        uuid = raw_uuid.lower()
        host = parsed.hostname

        if not host:
            return ""

        host = host.rstrip(".")
        if not host:
            return ""

        try:
            port = parsed.port
            if port is None:
                port = 443
        except ValueError:
            return ""

        if not 1 <= port <= 65535:
            return ""

        query = parse_uri_query(parsed.query)

        security_original = first(query, "security", "none").lower()
        security = security_original or "none"
        transport = first(query, "type", "tcp").lower() or "tcp"

        # XHTTP is deliberately not supported by the original rules.
        if transport == "xhttp":
            return ""

        sni = first(query, "sni")
        fp = first(query, "fp").lower()
        pbk = first(query, "pbk")
        sid = first(query, "sid")
        flow = first(query, "flow")
        path = normalize_path(first(query, "path"))
        # WebSocket and HTTP upgrade paths must be absolute paths.
        if transport in {"ws", "httpupgrade"} and path and not path.startswith("/"):
            path = "/" + path
        service_name = first(query, "serviceName")
        host_header = first(query, "host")
        alpn = normalize_alpn(first(query, "alpn"))
        allow_insecure = first(query, "allowInsecure")
        packet_encoding = first(query, "packetEncoding")

        if fp not in ALLOWED_FP:
            fp = "chrome"

        # Reality without a public key is rejected.
        if security == "reality" and not pbk:
            return ""

        # Only this flow is retained, and only for TCP + TLS/Reality.
        if not (
            flow == "xtls-rprx-vision"
            and transport == "tcp"
            and security_original in {"tls", "reality"}
        ):
            flow = ""

        # Build the normalized query in a predictable order.
        params = [("encryption", "none")]

        if security == "reality":
            params.append(("security", "reality"))
            if sni:
                params.append(("sni", sni))
            params.append(("fp", fp))
            params.append(("pbk", pbk))
            if sid:
                params.append(("sid", sid))

        elif (
            security == "tls"
            or sni
            or first(query, "fp")
            or alpn
            or allow_insecure
        ):
            params.append(("security", "tls"))
            if sni:
                params.append(("sni", sni))
            params.append(("fp", fp))
            if alpn:
                params.append(("alpn", alpn))
            if allow_insecure:
                params.append(("allowInsecure", allow_insecure))

        else:
            params.append(("security", "none"))

        if flow:
            params.append(("flow", flow))

        if packet_encoding == "xudp":
            params.append(("packetEncoding", "xudp"))

        # Supported transports.
        if transport == "grpc":
            params.append(("type", "grpc"))
            if service_name:
                params.append(("serviceName", service_name))

        elif transport == "ws":
            params.append(("type", "ws"))
            if path:
                params.append(("path", path))
            if host_header:
                params.append(("host", host_header))

        elif transport == "httpupgrade":
            params.append(("type", "httpupgrade"))
            if path:
                params.append(("path", path))
            if host_header:
                params.append(("host", host_header))

        else:
            # Unknown transport values are normalized to TCP.
            params.append(("type", "tcp"))

        # IPv6 addresses must be enclosed in square brackets.
        authority_host = f"[{host}]" if ":" in host else host
        authority = f"{uuid}@{authority_host}:{port}"

        # Keep slashes literal only in the path value. All other query
        # values retain URLSearchParams-style quote_plus encoding.
        # Literal plus signs remain %2B; spaces remain '+'.
        normalized_query = "&".join(
            f"{quote_plus(key)}={quote_plus(value, safe='/' if key == 'path' else '')}"
            for key, value in params
        )
        result = f"vless://{authority}?{normalized_query}"

        tag = clean_tag(unquote(parsed.fragment))
        if tag:
            result += "#" + quote(tag, safe="._-")

        return result

    except (ValueError, UnicodeError):
        return ""


def extract_links(text):
    """Find VLESS links in ordinary text, without Base64/JSON decoding."""
    return LINK_RE.findall(text)


def normalize_text(text):
    """Extract, normalize and discard rejected VLESS links."""
    output = []

    for link in extract_links(text):
        normalized = normalize_link(link)
        if normalized:
            output.append(normalized)

    return output


def main():
    parser = argparse.ArgumentParser(
        description="Normalize VLESS links from plain-text files."
    )
    parser.add_argument("input", help="Input TXT file")
    parser.add_argument("output", help="Output TXT file")
    args = parser.parse_args()

    try:
        with open(args.input, "r", encoding="utf-8", errors="replace") as file:
            text = file.read()

        links = normalize_text(text)

        with open(args.output, "w", encoding="utf-8") as file:
            if links:
                file.write("\n".join(links) + "\n")

        print(f"Found and normalized: {len(links)}")
        print(f"Output: {args.output}")

    except OSError as error:
        print(f"File error: {error}", file=sys.stderr)
        return 1

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
  
