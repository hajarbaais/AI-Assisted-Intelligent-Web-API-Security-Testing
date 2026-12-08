"""Workflow recorder (Member A, Sprint 2, epic E3) - a multi-step flow as a state machine.

Input: the ordered HTTP exchanges of ONE business flow (add to basket -> basket ->
checkout), recorded either
- live, by the headless browser driven by a flow definition (plugin recon.workflows), or
- from a HAR file the operator saved in the browser (DevTools > Network > Save as HAR).

Output: a WorkflowOut (ADR-004) with, in addition to the ordered steps:
- states / transitions : every state-changing step (POST/PUT/PATCH/DELETE) moves the flow
  from state S(k-1) to S(k); GET steps are "reads" inside the current state;
- data flow ("tokens")  : step 3 USES a value that step 2 RETURNED (an id, a token, a
  CSRF value). Example: PUT /api/BasketItems/{id} uses `data.id` from the POST response.
These links are what Sprint 5 needs to skip, reorder and replay steps meaningfully.

Secrets never leave this module: Authorization/Cookie headers are not stored, and body
values whose key looks secret (password, token, card...) are replaced by '***'.
"""
from __future__ import annotations

import base64
import json
import re
from typing import Any, Iterable
from urllib.parse import parse_qsl, urlsplit

WRITE_METHODS = {"POST", "PUT", "PATCH", "DELETE"}
STATIC = re.compile(r"\.(js|mjs|css|png|jpe?g|gif|svg|ico|webp|avif|woff2?|ttf|eot|map)(\?|$)|/socket\.io/|"
                    r"/assets/|/i18n/", re.I)
SECRET_KEY = re.compile(r"pass(word)?|pwd|secret|token|otp|totp|cvv|cvc|card.?num|pan|api.?key|auth", re.I)
ID_KEY = re.compile(r"(^|_)(id|uuid|guid)$|[a-z0-9]Id$|^(bid|sid|pid|uid)$", re.I)
UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.I)
HEX = re.compile(r"^[0-9a-f]{16,}$", re.I)
MAX_VALUES = 400            # values remembered per response


def path_template(path: str) -> str:
    """'/api/BasketItems/7' -> '/api/BasketItems/{id}'. Local helper until the runner's shared
    normalize_path (ADR-004, Member B) exists; same rules: numbers, UUIDs, long hex."""
    segs = []
    for seg in path.split("/"):
        segs.append("{id}" if seg.isdigit() or UUID.match(seg) or HEX.match(seg) else seg)
    return "/".join(segs) or "/"


def _flatten(doc: Any, prefix: str = "", depth: int = 0) -> Iterable[tuple[str, Any]]:
    """('data.id', 7), ('data.items.0.ProductId', 1) ... scalars only, depth-limited."""
    if depth > 6:
        return
    if isinstance(doc, dict):
        for k, v in doc.items():
            yield from _flatten(v, f"{prefix}.{k}" if prefix else str(k), depth + 1)
    elif isinstance(doc, list):
        for i, v in enumerate(doc[:20]):
            yield from _flatten(v, f"{prefix}.{i}" if prefix else str(i), depth + 1)
    elif isinstance(doc, (str, int, float)) and not isinstance(doc, bool):
        yield prefix, doc


def _json(body: bytes | str | None) -> Any:
    if not body:
        return None
    try:
        return json.loads(body)
    except (ValueError, TypeError):
        return None


def _last_key(path: str) -> str:
    parts = [p for p in path.split(".") if not p.isdigit()]
    return parts[-1] if parts else path


def _stem(name: str) -> str:
    """'BasketItems' -> 'basketitem', 'BasketId' -> 'basket', 'user_id' -> 'user'."""
    s = re.sub(r"[_\-]?(id|uuid|guid)$", "", name, flags=re.I).lower().replace("_", "").replace("-", "")
    return s[:-1] if s.endswith("s") else s


def _significant(value: Any, key: str, other_key: str, resource: str | None = None, other_path: str = "") -> bool:
    """Is an equal value a real data-flow link, not a coincidence?
    - long strings (tokens) and long numbers: yes;
    - short values (ids like 2 or 7): both sides must be id-like AND talk about the same resource:
      /rest/basket/2 may take 2 from 'BasketId' or from a /rest/basket/... answer, not from a
      /api/Quantitys record that also has id 2."""
    s = str(value)
    if (len(s) >= 8 and not s.isdigit()) or (len(s) >= 5 and s.isdigit()):
        return True
    if not (ID_KEY.search(_last_key(key)) and ID_KEY.search(_last_key(other_key))):
        return False
    r = _stem(resource or "")
    if not r:
        return True
    return r in other_key.lower().replace("_", "") or r in other_path.lower()


def _inputs(ex: dict) -> list[tuple[str, str, Any]]:
    """Values a request SENDS: [(location, name, value)] - path segments, query, JSON/form body, headers."""
    p = urlsplit(ex["url"])
    out: list[tuple[str, str, Any]] = []
    segs = p.path.split("/")
    for i, seg in enumerate(segs):
        if seg and (seg.isdigit() or UUID.match(seg) or HEX.match(seg)):
            out.append(("path", f"segment{i}", seg))     # resource name = segs[i-1] (see _resource)
    out += [("query", k, v) for k, v in parse_qsl(p.query, keep_blank_values=False)]
    body = ex.get("req_body")
    doc = _json(body)
    if doc is not None:
        out += [("body", k, v) for k, v in _flatten(doc)]
    elif body:
        text = body.decode("utf-8", "replace") if isinstance(body, bytes) else str(body)
        out += [("body", k, v) for k, v in parse_qsl(text)]
    for k, v in (ex.get("req_headers") or {}).items():
        if k.lower().startswith(("x-csrf", "x-xsrf", "x-request-id", "if-match")):
            out.append(("header", k, v))
    return out


def _resource(ex: dict, loc: str, name: str) -> str | None:
    """What an id is about: the path segment before it, or the body/query key without 'Id'."""
    if loc == "path":
        segs = urlsplit(ex["url"]).path.split("/")
        i = int(name.removeprefix("segment"))
        return segs[i - 1] if i > 0 and not segs[i - 1].isdigit() else None
    last = _last_key(name)
    return last if ID_KEY.search(last) and _stem(last) else None


def _outputs(ex: dict) -> list[tuple[str, Any]]:
    """Values a response RETURNS: [('response.data.id', 7), ('header.location', ...), ('cookie.sid', ...)]."""
    out = [(f"response.{k}", v) for k, v in _flatten(_json(ex.get("resp_body")))][:MAX_VALUES]
    for k, v in (ex.get("resp_headers") or {}).items():
        if k.lower() == "location":
            out.append(("header.location", v))
            out += [("header.location.segment", seg) for seg in urlsplit(v).path.split("/") if seg.isdigit()]
        elif k.lower() == "set-cookie":
            name, _, rest = v.partition("=")
            out.append((f"cookie.{name.strip()}", rest.split(";")[0]))
    return out


def _mask_body(doc: Any) -> Any:
    if isinstance(doc, dict):
        return {k: ("***" if SECRET_KEY.search(str(k)) and not isinstance(v, (dict, list)) else _mask_body(v))
                for k, v in doc.items()}
    if isinstance(doc, list):
        return [_mask_body(v) for v in doc[:20]]
    if isinstance(doc, str) and len(doc) > 120:
        return doc[:120] + "..."
    return doc


def _keep(ex: dict, base_url: str) -> bool:
    return ex["url"].startswith(base_url) and not STATIC.search(urlsplit(ex["url"]).path)


def build_workflow(name: str, exchanges: list[dict], base_url: str, *, role: str | None = None,
                   account: str | None = None, source: str = "recorded") -> dict:
    """WorkflowOut dict (ADR-004: name, source, steps) + states, transitions, data flow."""
    base_url = base_url.rstrip("/")
    flow = [e for e in exchanges if _keep(e, base_url)]
    # collapse repeats: the same read in the same state is one step (SPAs poll /whoami, /basket...)
    steps_ex, seen_reads, state = [], set(), 0
    for e in flow:
        m = e["method"].upper()
        key = (m, path_template(urlsplit(e["url"]).path), state)
        if m not in WRITE_METHODS:
            if key in seen_reads:
                continue
            seen_reads.add(key)
        else:
            state += 1
        steps_ex.append(e)

    steps, states, transitions, produced = [], [{"id": "S0", "after": "start"}], [], []
    state = 0
    for i, e in enumerate(steps_ex, start=1):
        m = e["method"].upper()
        p = urlsplit(e["url"])
        tpl = path_template(p.path)
        consumes = []
        for loc, nm, val in _inputs(e):
            res_name = _resource(e, loc, nm)
            for j, out_key, out_val, out_path in reversed(produced):        # latest producer wins
                if str(out_val) == str(val) and _significant(val, nm if loc != "path" else "id", out_key,
                                                             res_name, out_path):
                    consumes.append({"from_step": j, "from": out_key, "to": f"{loc}.{nm}",
                                     "kind": "id" if ID_KEY.search(_last_key(out_key)) or loc == "path" else "token"})
                    break
        write = m in WRITE_METHODS
        before = f"S{state}"
        if write and e.get("sent", True) and (e.get("status") or 0) < 400:
            state += 1
            states.append({"id": f"S{state}", "after": f"{m} {tpl}"})
            transitions.append({"from": before, "to": f"S{state}", "step": i})
        body = _json(e.get("req_body"))
        steps.append({
            "index": i, "method": m, "path_template": tpl, "url": e["url"], "kind": "write" if write else "read",
            "status": e.get("status"), "sent": e.get("sent", True), "state_before": before, "state_after": f"S{state}",
            "params": sorted({f"{loc}:{nm}" for loc, nm, _ in _inputs(e) if loc != "path"}),
            "body_example": _mask_body(body) if body is not None else None,
            "consumes": consumes, "depends_on": sorted({c["from_step"] for c in consumes}),
            "note": e.get("action") or ""})
        if e.get("sent", True):
            produced += [(i, k, v, p.path) for k, v in _outputs(e)]
    return {
        "name": name, "source": source, "steps": steps, "base_url": base_url, "role": role, "account": account,
        "states": states, "transitions": transitions, "start_state": "S0", "end_state": f"S{state}",
        "writes": sum(1 for s in steps if s["kind"] == "write"),
        "not_sent": sum(1 for s in steps if not s["sent"]),
    }


# ------------------------------------------------------------------ HAR import

def exchanges_from_har(har: dict, guard=None) -> tuple[list[dict], list[str]]:
    """HAR 1.2 -> exchanges. Entries the scope guard refuses are dropped and returned separately.
    Nothing is sent: a HAR import makes no request."""
    kept, dropped = [], []
    for entry in (har.get("log") or {}).get("entries") or []:
        rq, rs = entry.get("request") or {}, entry.get("response") or {}
        method, url = str(rq.get("method", "GET")).upper(), str(rq.get("url", ""))
        if guard is not None and not guard.check(url, method).allowed:
            dropped.append(f"{method} {url}")
            continue
        content = rs.get("content") or {}
        text = content.get("text") or ""
        resp_body = base64.b64decode(text) if content.get("encoding") == "base64" else text.encode()
        kept.append({
            "method": method, "url": url,
            "req_headers": {h["name"]: h["value"] for h in rq.get("headers") or []
                            if h.get("name", "").lower() not in ("authorization", "cookie")},
            "req_body": ((rq.get("postData") or {}).get("text") or "").encode() or None,
            "status": rs.get("status"),
            "resp_headers": {h["name"]: h["value"] for h in rs.get("headers") or []
                             if h.get("name", "").lower() in ("location", "set-cookie", "content-type")},
            "resp_body": resp_body[:200_000], "sent": True, "action": entry.get("comment") or None})
    return kept, dropped
