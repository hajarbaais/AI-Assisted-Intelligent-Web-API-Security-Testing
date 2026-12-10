"""Member A - Sprint 2: coverage measurement against the ground truth."""
import importlib.util
from pathlib import Path

_spec = importlib.util.spec_from_file_location(
    "lab_coverage", Path(__file__).resolve().parents[2] / "lab" / "coverage.py")
cov = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(cov)

GT = {"base_url": "http://localhost:3000", "vulnerabilities": [
    {"id": "A", "endpoint": "POST /rest/user/login"},
    {"id": "B", "endpoint": "GET /rest/basket/{id}"},
    {"id": "C", "endpoint": "GET /#/search"},
    {"id": "D", "endpoint": "GET /ftp/package.json.bak%2500.md"},
    {"id": "E", "endpoint": "Authorization: Bearer"},                 # not an HTTP path: not counted
    {"id": "F", "endpoint": "PUT /api/BasketItems/{id}"},
]}


def test_gt_endpoints_skips_non_paths():
    assert set(cov.gt_endpoints(GT)) == {("POST", "/rest/user/login"), ("GET", "/rest/basket/{id}"),
                                         ("GET", "/#/search"), ("GET", "/ftp/package.json.bak%2500.md"),
                                         ("PUT", "/api/BasketItems/{id}")}


def test_coverage_matching_rules():
    assets = [
        {"kind": "endpoint", "value": "http://localhost:3000/rest/user/login", "data": {}},           # JS: no method
        {"kind": "endpoint", "value": "GET http://localhost:3000/rest/basket/6 as alice",
         "data": {"method": "GET", "url": "http://localhost:3000/rest/basket/6"}},
        {"kind": "endpoint", "value": "GET http://localhost:3000/#/search",
         "data": {"method": "GET", "url": "http://localhost:3000/#/search"}},
        {"kind": "path", "value": "http://localhost:3000/ftp/package.json.bak%00.md", "data": {}},
        {"kind": "endpoint", "value": "GET http://localhost:3000/api/BasketItems/1",                  # wrong method
         "data": {"method": "GET", "url": "http://localhost:3000/api/BasketItems/1"}},
        {"kind": "endpoint", "value": "http://other:9999/rest/basket/1", "data": {}},                # other host
    ]
    pct, found, missing = cov.coverage(assets, GT)
    assert [m[:2] for m in missing] == [("PUT", "/api/BasketItems/{id}")]
    assert round(pct) == 80


def test_graphql_operations_matched_by_name():
    gt = {"base_url": "http://localhost:5013", "vulnerabilities": [
        {"id": "S", "endpoint": "POST /graphql", "discover": "MUTATION importPaste"},
        {"id": "Q", "endpoint": "POST /graphql", "discover": "QUERY pastes"},
        {"id": "E", "endpoint": "POST /graphql"}]}
    assets = [
        {"kind": "endpoint", "value": "POST http://localhost:5013/graphql",
         "data": {"method": "POST", "url": "http://localhost:5013/graphql"}},
        {"kind": "endpoint", "value": "MUTATION http://localhost:5013/graphql#importPaste",
         "data": {"method": "MUTATION", "url": "http://localhost:5013/graphql", "operation": "importPaste"}},
        {"kind": "endpoint", "value": "QUERY http://localhost:5013/graphql#paste",          # not "pastes"
         "data": {"method": "QUERY", "url": "http://localhost:5013/graphql", "operation": "paste"}},
    ]
    pct, found, missing = cov.coverage(assets, gt)
    assert [m[2] for m in missing] == [["Q"]] and round(pct) == 67
