"""Member A - Sprint 3: optional external-tool wrappers (nuclei, dalfox, sqlmap)."""
import httpx
import pytest

from warden.core.plugin import Target, all_plugins
from warden.plugins.tools.external import Dalfox, Nuclei, Sqlmap

from conftest import lab_scope
from test_attack_base import ep
from test_recon_part1 import make_ctx


def test_tools_registered():
    assert {"tools.nuclei", "tools.dalfox", "tools.sqlmap"} <= set(all_plugins())


def test_missing_tool_is_skipped_cleanly(httpserver):
    # nuclei/dalfox are not installed in the lab -> no error, no findings, does not apply
    ctx, t = make_ctx(httpserver.port)
    n = Nuclei()
    if not n.available():
        assert n.applies_to(t, ctx) is False
        res = n.run(t, ctx)
        assert res.findings == [] and res.errors == []


def test_nuclei_parse():
    out = ('{"template-id":"tech-detect","info":{"name":"Tech Detect","severity":"info",'
           '"tags":["tech"],"classification":{"cwe-id":["CWE-200"]}},"matched-at":"http://x/"}\n'
           'garbage line\n'
           '{"template-id":"xss","info":{"name":"Reflected XSS","severity":"high"},'
           '"matched-at":"http://x/?q=1","request":"GET /?q=1","response":"<script>"}\n')
    fs = Nuclei._parse(out)
    assert len(fs) == 2
    assert fs[0].severity == "info" and fs[0].cwe == [200] and fs[0].status == "probable"
    assert fs[1].severity == "high" and fs[1].title == "[nuclei] Reflected XSS"


def test_dalfox_parse():
    out = ('some banner\n[{"type":"V","inject_type":"inHTML-URL","poc":"http://x/?q=<svg onload=alert(1)>",'
           '"evidence":"line 12","cwe":"CWE-79","severity":"high","message_str":"Triggered XSS Payload",'
           '"data":"http://x/?q=FUZZ"}]\n')
    fs = Dalfox._parse(out)
    assert len(fs) == 1 and fs[0].status == "verified" and 79 in fs[0].cwe and fs[0].severity == "high"


def test_sqlmap_parse():
    out = """sqlmap identified the following injection point(s) with a total of 29 HTTP(s) requests:
---
Parameter: #1* (URI)
    Type: boolean-based blind
    Title: AND boolean-based blind - WHERE or HAVING clause
    Payload: http://localhost:5002/users/v1/name1' AND 2050=2050 AND 'x'='x

    Type: UNION query
    Title: Generic UNION query (NULL) - 5 columns
    Payload: http://localhost:5002/users/v1/-8840' UNION ALL SELECT NULL...
---
back-end DBMS: SQLite
"""
    fs = Sqlmap._parse(out, "http://localhost:5002/users/v1/name1*")
    assert len(fs) == 1
    f = fs[0]
    assert f.status == "verified" and f.severity == "critical" and 89 in f.cwe
    assert f.data["dbms"] == "SQLite" and "#1*" in f.data["parameters"]
    assert "boolean-based blind" in f.description and "UNION query" in f.description


def test_sqlmap_parse_no_vuln():
    assert Sqlmap._parse("all tested parameters do not appear to be injectable", "http://x") == []


@pytest.mark.skipif(not Sqlmap().available(), reason="sqlmap not installed")
def test_live_vampi_sqlmap():
    try:
        httpx.get("http://localhost:5002/createdb", timeout=5)
        if httpx.get("http://localhost:5002/users/v1", timeout=5).status_code != 200:
            pytest.skip("VAmPI not up")
    except Exception:
        pytest.skip("VAmPI not reachable")
    from warden.core.http import ScopedClient
    from warden.core.plugin import Context
    from warden.scope.guard import ScopeGuard
    scope = lab_scope(in_scope={"domains": ["localhost:5002"], "ips": [], "paths_excluded": []})
    ctx = Context(scope=scope, http=ScopedClient(ScopeGuard(scope)), targets=[])
    t = Target("http://localhost:5002")
    ctx.targets = [t]
    ctx.assets = [ep("GET", "http://localhost:5002/users/v1/{username}",
                     [{"name": "username", "location": "path", "type": "string", "example": "name1"}],
                     path_template="/users/v1/{username}")]
    res = Sqlmap().run(t, ctx)
    assert any(f.status == "verified" and f.data["tool"] == "sqlmap" for f in res.findings), res.errors
