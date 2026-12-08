"""Member A - Sprint 3: attack foundation (injection, verify helpers, OAST, evidence, dedupe)."""
import time

import httpx
import pytest
from werkzeug.wrappers import Response

from warden.attack import base, verify
from warden.attack.evidence import EvidenceStore
from warden.attack.oast import LocalOASTCollector
from warden.attack.pipeline import dedupe
from warden.core.plugin import AssetOut, FindingOut

from test_recon_part1 import make_ctx


def ep(method, url, params, **extra):
    return AssetOut(kind="endpoint", value=f"{method} {url}",
                    data={"method": method, "url": url, "params": params, "in_scope": True, **extra})


# ---------------- injection points & request building
def test_iter_points_dedupes_and_filters(httpserver):
    ctx, t = make_ctx(httpserver.port)
    ctx.assets = [
        ep("GET", t.base_url + "/search", [{"name": "q", "location": "query", "type": "string"}]),
        ep("GET", t.base_url + "/search", [{"name": "q", "location": "query", "type": "string"}]),  # dup
        ep("POST", t.base_url + "/api/users", [{"name": "name", "location": "body", "type": "string"},
                                               {"name": "age", "location": "body", "type": "integer"}]),
        ep("GET", t.base_url + "/u/{id}", [{"name": "id", "location": "path", "type": "integer"}]),
        ep("GET", "http://evil.example/x", [{"name": "q", "location": "query", "type": "string"}]),  # out of scope
        ep("GET", t.base_url + "/static", [{"name": "_", "location": "query", "type": "string"}]),   # skipped name
    ]
    pts = list(base.iter_points(ctx, t))
    labels = sorted(p.label() for p in pts)
    assert labels == ["GET /search [query:q]", "GET /u/{id} [path:id]",
                      "POST /api/users [body:age]", "POST /api/users [body:name]"]


def test_send_injects_one_param_keeps_baseline(httpserver):
    seen = {}

    def handler(request):
        seen["args"] = dict(request.args)
        seen["form"] = dict(request.form)
        seen["path"] = request.path
        return Response("ok")
    httpserver.expect_request("", method="POST").respond_with_handler(handler)
    httpserver.expect_request("", method="GET").respond_with_handler(handler)
    ctx, t = make_ctx(httpserver.port)
    ctx.assets = [ep("POST", t.base_url + "/x", [{"name": "q", "location": "query", "type": "string"},
                                                 {"name": "n", "location": "body", "type": "integer"}])]

    class P(base.AttackPlugin):
        from warden.core.plugin import PluginMeta
        meta = PluginMeta(id="web.test", name="t", category="web_vulns", intensity="intrusive")

        def attack(self, point, ctx):
            return []
    plugin = P()
    point = next(p for p in base.iter_points(ctx, t) if p.name == "q")
    plugin.send(point, "PAYLOAD'\"", ctx)
    assert seen["args"] == {"q": "PAYLOAD'\""}      # only q is a query param, injected
    assert seen["form"] == {"n": "1"}                 # n is a body param, kept at baseline


def test_path_injection(httpserver):
    seen = {}
    httpserver.expect_request("", method="GET").respond_with_handler(
        lambda r: (seen.update(path=r.path), Response("ok"))[1])
    ctx, t = make_ctx(httpserver.port)
    ctx.assets = [ep("GET", t.base_url + "/files/{id}", [{"name": "id", "location": "path", "type": "integer"}])]

    from warden.core.plugin import PluginMeta

    class Q(base.AttackPlugin):
        meta = PluginMeta(id="web.path", name="t", category="web_vulns", intensity="intrusive")

        def attack(self, point, ctx):
            return []
    point = next(base.iter_points(ctx, t))
    Q().send(point, "../../etc/passwd", ctx)
    assert seen["path"].endswith("/etc/passwd")


# ---------------- verify helpers
def test_reflected_and_similar(httpserver):
    r1 = httpx.Response(200, text="hello world foo", request=httpx.Request("GET", "http://x"))
    r2 = httpx.Response(200, text="hello world bar", request=httpx.Request("GET", "http://x"))
    r3 = httpx.Response(500, text="x" * 9000, request=httpx.Request("GET", "http://x"))
    assert verify.reflected(r1, "foo") and not verify.reflected(r1, "zzz")
    assert verify.similar(r1, r2) and not verify.similar(r1, r3)


def test_differential():
    def resp(status, body):
        return httpx.Response(status, text=body, request=httpx.Request("GET", "http://x"))
    true_r = resp(200, "a" * 2000)        # 1=1 -> full page
    false_r = resp(200, "no results")     # 1=2 -> empty
    ok = verify.differential(true_r, false_r)
    assert ok.verified
    # unstable page: control pair also differs -> not verified
    bad = verify.differential(true_r, false_r, control_true=resp(200, "p" * 2000), control_false=resp(200, "q" * 50))
    assert not bad.verified
    # identical -> not verified
    assert not verify.differential(resp(200, "same"), resp(200, "same")).verified


def test_confirm_timing_rejects_noise_accepts_real():
    base_t = iter([0.1, 0.12, 0.09, 0.11] * 3)
    inj_t = iter([5.1, 5.0, 5.2, 5.05] * 3)
    good = verify.confirm_timing(lambda: next(inj_t), lambda: next(base_t), delay=5)
    assert good.verified and good.injected_median > 5
    # one lucky slow baseline request -> overlap -> rejected
    noisy_base = iter([0.1, 6.0, 0.1, 0.1])
    noisy_inj = iter([5.1, 5.0, 5.2, 5.0])
    assert not verify.confirm_timing(lambda: next(noisy_inj), lambda: next(noisy_base), delay=5).verified


# ---------------- OAST
def test_oast_collector_records_token_callbacks():
    with LocalOASTCollector() as oast:
        token, url = oast.token()
        assert not oast.received(token)
        httpx.get(url)                                      # the "target" calls back
        hits = oast.hits(token, wait=2)
        assert len(hits) == 1 and hits[0].method == "GET" and token in hits[0].path
        other, _ = oast.token()
        assert not oast.received(other)                     # different token, no hit


# ---------------- evidence store & dedupe
def test_evidence_store(tmp_path):
    store = EvidenceStore(tmp_path, engagement=7)
    entry = store.save("web.sqli GET /search q", [{"request": "GET /search?q=1", "response": "HTTP 200",
                                                   "note": "boolean diff"}], meta={"param": "q"})
    assert (tmp_path / "7" / entry["id"] / entry["files"][0]).exists()
    assert entry["meta"]["param"] == "q" and "boolean diff" in (tmp_path / "7" / entry["id"] / entry["files"][0]).read_text()


def test_dedupe_keeps_strongest_and_merges_evidence():
    def f(status, ev):
        return FindingOut(title="SQLi", severity="high", url="http://x/search?q=1", description="d",
                          status=status, wstg=["WSTG-INPV-05"], data={"param": "q"}, evidence=[{"note": ev}])
    out = dedupe([f("probable", "a"), f("verified", "b"), f("rejected", "c")])
    assert len(out) == 1 and out[0].status == "verified"
    assert {e["note"] for e in out[0].evidence} == {"a", "b", "c"}
