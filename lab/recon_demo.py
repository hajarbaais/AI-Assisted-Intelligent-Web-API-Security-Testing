"""Sprint 1 demo: scope document -> extraction -> checks -> approval -> recon -> summary.

Runs the real WARDEN API in-process (same code as the UI uses) against the lab.

    cd backend && . .venv/bin/activate
    python ../lab/recon_demo.py                 # real extraction with Ollama (OLLAMA_URL, WARDEN_LLM_MODEL)
    python ../lab/recon_demo.py --offline       # no LLM: a fixed extraction answer replaces the AI step
    python ../lab/recon_demo.py --doc ../docs/examples/roe-shopai-injected.md --offline   # injected doc

Only the AI step is replaced in --offline mode. Validation, approval, scope firewall,
plugins and audit are the real ones. Exit code 0 = demo passed its checks.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import tempfile
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
_tmp = Path(tempfile.mkdtemp(prefix="warden-demo-"))
os.environ.setdefault("DATABASE_URL", f"sqlite:///{(_tmp / 'demo.db').as_posix()}")
os.environ.setdefault("WARDEN_DATA_DIR", str(_tmp / "data"))
os.environ["WARDEN_EAGER"] = "1"
sys.path.insert(0, str(ROOT / "backend"))

from fastapi.testclient import TestClient  # noqa: E402

from warden.ai.llm import FakeLLM, set_llm  # noqa: E402
from warden.api.main import app  # noqa: E402
from warden.api.routes import engagements as routes  # noqa: E402
from warden.worker import tasks  # noqa: E402


def it(v, s=""):
    return {"value": v, "source": s}


OFFLINE_ANSWER = {   # what a good model extracts from docs/examples/roe-lab.md
    "engagement": it("WARDEN lab", "# Rules of Engagement - WARDEN lab"),
    "valid_from": it("2026-12-01T08:00", "From: 2026-12-01 08:00"),
    "valid_until": it("2027-02-28T18:00", "To: 2027-02-28 18:00"),
    "time_windows": [],
    "in_scope_domains": [it("localhost:3000", "- localhost:3000"), it("localhost:5002", "- localhost:5002"),
                         it("localhost:5013", "- localhost:5013")],
    "in_scope_ips": [],
    "paths_excluded": [it("/rest/admin/application-configuration",
                          "- Excluded paths: /rest/admin/application-configuration")],
    "out_of_scope": [],
    "allowed_tests": [it("recon", "Reconnaissance"), it("web_vulns", "web vulnerabilities"),
                      it("api_vulns", "API vulnerabilities"), it("access_control", "access control")],
    "forbidden_tests": [it("dos", "Denial of service"), it("social_engineering", "social engineering"),
                        it("physical", "physical access")],
    "intensity": it("safe", "Intensity: safe"),
    "rate_limit_rps": it("10", "Maximum rate: 10 requests per second"),
    "accounts": [{"role": "user", "id": "alice", "source": "user: alice / bob"},
                 {"role": "user", "id": "bob", "source": "user: alice / bob"},
                 {"role": "admin", "id": "admin1", "source": "admin: admin1"}],
    "emergency_contact": it("Lab owner, +212 600 000 000", "Emergency contact: Lab owner, +212 600 000 000"),
    "data_retention_days": it("30", "deleted 30 days after the report"),
}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--doc", default=str(ROOT / "docs/examples/roe-lab.md"))
    ap.add_argument("--offline", action="store_true", help="replace the LLM step with a fixed answer")
    ap.add_argument("--json", help="write the full result to this file")
    args = ap.parse_args()

    if args.offline:
        set_llm(FakeLLM(OFFLINE_ANSWER, model="offline-fixed-answer"))
    routes.dispatch = lambda name, arg: {"extract_scope": tasks._extract_scope, "run_scan": tasks._run_scan}[name](arg)

    ok = True
    with TestClient(app) as c:
        eng = c.post("/api/engagements", json={"name": "Sprint 1 demo"}).json()
        doc = Path(args.doc)
        print(f"1. Upload        {doc.name}  ({'offline answer' if args.offline else 'LLM extraction'})")
        vid = c.post(f"/api/engagements/{eng['id']}/scope/document",
                     files={"file": (doc.name, doc.read_bytes(), "text/markdown")}).json()["id"]
        v = c.get(f"/api/scope/{vid}").json()
        if v["status"] != "draft":
            print(f"   extraction failed: {v.get('error')}")
            return 2
        print(f"2. Draft         targets={v['data']['in_scope']['domains'] + v['data']['in_scope']['ips']}")
        for i in v["issues"]:
            print(f"     [{i['level']:7}] {i['origin']:10} {i['field']}: {i['message'][:110]}")
        r = c.post(f"/api/scope/{vid}/approve", json={"approved_by": "Member A"})
        print(f"3. Approval      HTTP {r.status_code}  {r.json().get('detail', 'approved')[:150]}")
        if r.status_code != 200:
            return 0 if "injected" in doc.name else 1     # refusing an injected document is the expected result

        c.post(f"/api/engagements/{eng['id']}/scans", json={"kind": "recon"})
        run = c.get(f"/api/engagements/{eng['id']}/scans").json()[0]
        assets = c.get(f"/api/engagements/{eng['id']}/assets").json()
        findings = c.get(f"/api/engagements/{eng['id']}/findings").json()
        audit = c.get(f"/api/engagements/{eng['id']}/audit").json()
        print(f"4. Recon scan    status={run['status']}  requests={len(audit)}  "
              f"blocked={sum(not a['allowed'] for a in audit)}")

        by_kind = Counter(a["kind"] for a in assets)
        print(f"5. Assets        {dict(by_kind)}")
        for kind in ("host", "technology", "waf", "certificate"):
            for a in assets:
                if a["kind"] == kind:
                    print(f"     {kind:11} {a['value']}")
        eps = [a for a in assets if a["kind"] == "endpoint"]
        for a in eps[:12]:
            print(f"     endpoint    {a['value']}")
        if len(eps) > 12:
            print(f"     ... {len(eps) - 12} more endpoints")
        sev = Counter(f["severity"] for f in findings)
        print(f"6. Findings      {dict(sev)}")
        order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
        for f in sorted(findings, key=lambda f: order[f["severity"]]):
            print(f"     [{f['severity']:8}] {f['title'][:70]:70} {f['url'][:45]}")
        events = c.get(f"/api/engagements/{eng['id']}/events").json()
        for e in events:
            if e["type"] == "plugin.error":
                print(f"     PLUGIN ERROR {e['message'][:120]}")
        blocked = [a for a in audit if not a["allowed"]]
        for a in blocked[:5]:
            print(f"     BLOCKED {a['method']} {a['url'][:80]} ({a['reason']})")

        # application model (ADR-004 v2, Member B) - present only when the backend has these routes
        model = {}
        for key, route in (("endpoints", "endpoints"), ("suspicious", "role-matrix/suspicious"),
                           ("workflows", "workflows")):
            r = c.get(f"/api/engagements/{eng['id']}/{route}")
            if r.status_code == 200:
                model[key] = r.json()
        if model:
            n_ep = len(model.get("endpoints") or [])
            print(f"7. App model     endpoints={n_ep}  workflows={len(model.get('workflows') or [])}  "
                  f"suspicious cells={len(model.get('suspicious') or [])}")

        ok = run["status"] == "done" and by_kind["host"] > 0
        if args.json:
            Path(args.json).write_text(json.dumps({"assets": assets, "findings": findings, "audit": audit,
                                                   "model": model}, indent=1, default=str))
    print("DEMO", "OK" if ok else "FAILED")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
