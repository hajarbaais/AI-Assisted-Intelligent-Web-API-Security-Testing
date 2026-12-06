import json
import os
import time

from proxy.scope_firewall import ScopeFirewall

from conftest import lab_scope


def test_no_scope_file_blocks_everything(tmp_path):
    fw = ScopeFirewall(scope_file=str(tmp_path / "missing.json"), audit_file=str(tmp_path / "a.jsonl"))
    d = fw.decide("https://shopai.lab/", "GET")
    assert not d.allowed and "no active scope" in d.reason


def test_enforces_scope_and_reloads(tmp_path):
    f = tmp_path / "scope.json"
    f.write_text(json.dumps(lab_scope()))
    fw = ScopeFirewall(scope_file=str(f), audit_file=str(tmp_path / "a.jsonl"))
    assert fw.decide("https://shopai.lab/", "GET").allowed
    assert not fw.decide("https://evil.com/", "GET").allowed

    # new approved scope without shopai.lab -> picked up without restart
    f.write_text(json.dumps(lab_scope(in_scope={"domains": ["other.lab"], "ips": [], "paths_excluded": []})))
    os.utime(f, (time.time() + 5, time.time() + 5))
    assert not fw.decide("https://shopai.lab/", "GET").allowed
    assert fw.decide("https://other.lab/", "GET").allowed


def test_corrupted_scope_blocks_everything(tmp_path):
    f = tmp_path / "scope.json"
    f.write_text("{not json")
    fw = ScopeFirewall(scope_file=str(f), audit_file=str(tmp_path / "a.jsonl"))
    assert not fw.decide("https://shopai.lab/", "GET").allowed


class _Req:
    def __init__(self, url):
        self.pretty_url, self.method = url, "GET"


class _Flow:
    def __init__(self, url):
        self.request, self.response = _Req(url), None


def test_request_hook_allows_and_audits(tmp_path):
    f = tmp_path / "scope.json"
    f.write_text(json.dumps(lab_scope()))
    audit = tmp_path / "a.jsonl"
    fw = ScopeFirewall(scope_file=str(f), audit_file=str(audit))
    flow = _Flow("https://shopai.lab/x")
    fw.request(flow)
    assert flow.response is None                      # forwarded untouched
    entry = json.loads(audit.read_text().splitlines()[-1])
    assert entry["allowed"] and entry["url"] == "https://shopai.lab/x"
