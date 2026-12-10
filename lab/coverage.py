"""Endpoint coverage vs ground truth (Sprint 2 'Done when': >= 80%).

    python lab/coverage.py /tmp/demo.json            # JSON written by lab/recon_demo.py --json
    python lab/coverage.py /tmp/demo.json --min 80   # exit code 1 if a target is below 80 %

For every vulnerability of lab/ground_truth/<target>.yaml that names an HTTP endpoint
("POST /rest/user/login", "GET /rest/basket/{id}", "GET /#/search"), checks that WARDEN
discovered it (any plugin: crawler, JS, OpenAPI, GraphQL, exposed files, role matrix).
A '{param}' in the ground truth matches any value; an endpoint seen without a method
(JS harvesting) matches any method. Endpoints that are not HTTP paths
("Authorization: Bearer") are not counted.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from urllib.parse import unquote, urlsplit

import yaml

GT_DIR = Path(__file__).resolve().parent / "ground_truth"
METHODS = {"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS", "QUERY", "MUTATION", "SUBSCRIPTION"}
GQL = {"QUERY", "MUTATION", "SUBSCRIPTION"}


def gt_endpoints(target: dict) -> dict[tuple[str, str], list[str]]:
    """{(METHOD, path): [vuln ids]} for the HTTP endpoints of one ground-truth file."""
    out: dict[tuple[str, str], list[str]] = {}
    for v in target.get("vulnerabilities") or []:
        ep = str(v.get("discover") or v.get("endpoint", "")).strip()   # 'discover' = path without payload
        parts = ep.split(" ", 1)
        if len(parts) != 2 or parts[0].upper() not in METHODS:
            continue
        if parts[0].upper() in GQL:                       # "MUTATION importPaste": a GraphQL operation
            path = "#op:" + parts[1].strip()
        elif parts[1].startswith("/"):
            path = parts[1].split("?")[0]
        else:
            continue
        out.setdefault((parts[0].upper(), path), []).append(v["id"])
    return out


def full_unquote(s: str, rounds: int = 5) -> str:
    """'%2500' -> '%00' -> NUL: decode until stable, so both sides compare the same way."""
    for _ in range(rounds):
        d = unquote(s)
        if d == s:
            break
        s = d
    return s


def pattern(path: str) -> re.Pattern:
    """'/rest/basket/{id}' -> regex; '/#/search' keeps its fragment; '%2500' compared decoded."""
    esc = re.escape(full_unquote(path).rstrip("/") or "/")
    esc = re.sub(r"\\\{[^}]+\\\}", r"[^/#?]+", esc)
    return re.compile("^" + esc + "/?$", re.I)


def discovered(assets: list[dict], base_url: str) -> list[tuple[str | None, str]]:
    """[(METHOD or None, path[#fragment])] seen on this base URL."""
    out = []
    for a in assets:
        if a.get("kind") not in ("endpoint", "path"):
            continue
        d = a.get("data") or {}
        method = (d.get("method") or "").upper() or None
        if method in GQL and d.get("operation") and str(d.get("url", "")).startswith(base_url):
            out.append((method, "#op:" + d["operation"]))     # GraphQL operation (compared by name)
            continue
        url = d.get("url")
        if not url:
            v = a.get("value", "")
            first, _, rest = v.partition(" ")
            if first.upper() in METHODS and rest:
                method, url = method or first.upper(), rest
            else:
                url = v
        url = url.split(" as ")[0]
        if not url.startswith(base_url):
            continue
        p = urlsplit(url)
        path = full_unquote(p.path) or "/"
        if p.fragment:                                  # SPA route: http://x/#/search -> "/#/search"
            path = path.rstrip("/") + "/#/" + p.fragment.lstrip("/").split("?")[0]
        out.append((method, path))
    return out


def coverage(assets: list[dict], gt: dict) -> tuple[float, list, list]:
    seen = discovered(assets, gt["base_url"].rstrip("/"))
    found, missing = [], []
    for (method, path), ids in sorted(gt_endpoints(gt).items()):
        rx = pattern(path)
        hit = any(rx.match(p.rstrip("/") or "/") and (m is None or m == method) for m, p in seen)
        (found if hit else missing).append((method, path, ids))
    total = len(found) + len(missing)
    return (100.0 * len(found) / total if total else 100.0), found, missing


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("result", help="JSON from lab/recon_demo.py --json")
    ap.add_argument("--min", type=float, default=0.0, help="fail if a scanned target is below this %%")
    args = ap.parse_args()
    assets = json.loads(Path(args.result).read_text())["assets"]
    worst = 100.0
    for f in sorted(GT_DIR.glob("*.yaml")):
        gt = yaml.safe_load(f.read_text())
        base = gt["base_url"].rstrip("/")
        if not any(str(a.get("value", "")).find(base) >= 0 or str((a.get("data") or {}).get("url", "")).startswith(base)
                   for a in assets):
            print(f"{gt['target']:11} not scanned")
            continue
        pct, found, missing = coverage(assets, gt)
        worst = min(worst, pct)
        print(f"{gt['target']:11} {pct:5.1f} %  ({len(found)}/{len(found) + len(missing)} ground-truth endpoints)")
        for m, p, ids in missing:
            print(f"   missing  {m:6} {p:45} {', '.join(ids)}")
    if args.min and worst < args.min:
        print(f"FAILED: below {args.min:.0f} %")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
