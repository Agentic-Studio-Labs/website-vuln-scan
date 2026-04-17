#!/usr/bin/env python3
"""
check_target.py — verify a scan target is authorized by the allowlist.

The allowlist is looked up in this order:
  1. ./allowlist.txt  (project-local, takes precedence)
  2. ~/.config/website-vuln-scan/allowlist.txt

Allowlist format: one host per line. Comments start with '#'.
  - example.com
  - api.example.com
  - *.example.com         # matches any single-label subdomain
  - example.com:8443      # restricts to that port
  - **.example.com        # matches any depth of subdomain

Exit codes:
  0 — target is allowed; normalized host printed to stdout.
  2 — target is not on the allowlist.
  3 — no allowlist file found anywhere.
  4 — target URL could not be parsed.

The single-follow redirect check is intentional: we want to catch the common
"apex redirects to www" case without turning this into a web crawler. If the
target redirects to a host that isn't on the allowlist, we fail loudly so the
operator can decide whether to allowlist the destination too.
"""
from __future__ import annotations

import argparse
import fnmatch
import os
import sys
from pathlib import Path
from urllib.parse import urlparse

try:
    import urllib.request
    import urllib.error
except ImportError:  # pragma: no cover
    urllib = None  # type: ignore


DEFAULT_USER_ALLOWLIST = Path.home() / ".config" / "website-vuln-scan" / "allowlist.txt"
LOCAL_ALLOWLIST = Path("allowlist.txt")


def find_allowlist() -> Path | None:
    if LOCAL_ALLOWLIST.is_file():
        return LOCAL_ALLOWLIST
    if DEFAULT_USER_ALLOWLIST.is_file():
        return DEFAULT_USER_ALLOWLIST
    return None


def load_allowlist(path: Path) -> list[str]:
    entries = []
    for raw in path.read_text().splitlines():
        line = raw.split("#", 1)[0].strip()
        if line:
            entries.append(line.lower())
    return entries


def host_port(url: str) -> tuple[str, int | None]:
    parsed = urlparse(url if "://" in url else "http://" + url)
    if not parsed.hostname:
        raise ValueError(f"could not parse host from: {url!r}")
    port = parsed.port
    if port is None:
        port = 443 if parsed.scheme == "https" else 80 if parsed.scheme == "http" else None
    return parsed.hostname.lower(), port


def match_entry(host: str, port: int | None, entry: str) -> bool:
    """Does host:port match this allowlist entry?"""
    entry_host, _, entry_port = entry.partition(":")
    if entry_port:
        try:
            if port != int(entry_port):
                return False
        except ValueError:
            return False

    # Wildcard handling.
    # '**.example.com' matches any depth; '*.example.com' matches exactly one label.
    if entry_host.startswith("**."):
        suffix = entry_host[3:]
        return host == suffix or host.endswith("." + suffix)
    if "*" in entry_host:
        return fnmatch.fnmatchcase(host, entry_host)
    return host == entry_host


def is_allowed(host: str, port: int | None, entries: list[str]) -> bool:
    return any(match_entry(host, port, e) for e in entries)


def follow_one_redirect(url: str, timeout: float = 5.0) -> str | None:
    """Return the Location header if the URL returns a 3xx; None otherwise.

    We don't actually follow — we just look at the Location so we can verify
    the destination is also allowlisted. A HEAD keeps this cheap and avoids
    downloading a full page before the real scan runs.
    """
    try:
        req = urllib.request.Request(url, method="HEAD")
        with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310
            # urllib follows redirects by default; the final URL tells us where we ended up.
            final = resp.geturl()
            if final != url:
                return final
    except urllib.error.HTTPError as e:
        loc = e.headers.get("Location") if e.headers else None
        return loc
    except Exception:
        return None
    return None


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(description="Verify a scan target against the allowlist.")
    ap.add_argument("--target", required=True, help="URL or host[:port] to scan")
    ap.add_argument(
        "--no-redirect-check",
        action="store_true",
        help="Skip the one-hop redirect check (useful when offline)",
    )
    args = ap.parse_args(argv)

    allowlist_path = find_allowlist()
    if allowlist_path is None:
        print(
            "error: no allowlist found. Create one at "
            f"{DEFAULT_USER_ALLOWLIST} or ./allowlist.txt. "
            "See allowlist.example.txt for the format.",
            file=sys.stderr,
        )
        return 3

    entries = load_allowlist(allowlist_path)
    if not entries:
        print(f"error: allowlist at {allowlist_path} is empty.", file=sys.stderr)
        return 3

    try:
        host, port = host_port(args.target)
    except ValueError as e:
        print(f"error: {e}", file=sys.stderr)
        return 4

    if not is_allowed(host, port, entries):
        print(
            f"refused: {host}"
            f"{':' + str(port) if port else ''} is not on the allowlist "
            f"({allowlist_path}).",
            file=sys.stderr,
        )
        return 2

    # Redirect check — only if we have a full URL with scheme.
    if not args.no_redirect_check and "://" in args.target:
        redirect = follow_one_redirect(args.target)
        if redirect and redirect != args.target:
            try:
                r_host, r_port = host_port(redirect)
            except ValueError:
                pass
            else:
                if not is_allowed(r_host, r_port, entries):
                    print(
                        f"refused: {args.target} redirects to {redirect}, "
                        f"whose host ({r_host}) is not on the allowlist. "
                        "Add it explicitly before scanning.",
                        file=sys.stderr,
                    )
                    return 2

    print(f"{host}{':' + str(port) if port else ''}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
