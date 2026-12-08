"""Application model: merge of contract v2 output, bridge, cardinality, role matrix, API."""
import pytest
from fastapi.testclient import TestClient

from warden.ai.llm import FakeLLM, set_llm
from warden.api.main import app
from warden.appmodel.merge import ModelMerger, from_assets
from warden.core.plugin import AssetOut, EndpointOut, ParamOut, WorkflowOut
from warden.db import SessionLocal, init_db
from warden.models import Endpoint, Engagement, Parameter, RoleAccess, Workflow
from warden.worker import tasks

B = "http://localhost:3000"
JWT = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.abcDEF123_-x"


@pytest.fixture
def s():
    init_db()
    s = SessionLocal()
    yield s
    s.rollback()
    s.close()


def _eng(s, name="model"):
    e = Engagement(name=name)
    s.add(e)
    s.commit()
    return e


def eps_of(s, eid):
    return {(e.method, e.path_template, e.operation): e
            for e in s.query(Endpoint).filter_by(engagement_id=eid)}


def test_merge_dedups_and_masks(s):
    e = _eng(s)
    m = ModelMerger(s, e.id)
    for i in (1, 2, 42):
        m.add_endpoint(EndpointOut(method="GET", url=f"{B}/api/Users/{i}", source="crawl", status=200,
                                   content_type="application/json; charset=utf-8", role="user", account="alice"))
    m.add_endpoint(EndpointOut(method="get", url=f"{B}/api/Users/7?token={JWT}", source="js",
                               params=[ParamOut(name="token", location="query", example=JWT),
                                       ParamOut(name="q", location="query", example="apple")]))
    s.commit()
    eps = eps_of(s, e.id)
    assert list(eps) == [("GET", "/api/Users/{id}", "")]
    ep = eps[("GET", "/api/Users/{id}", "")]
    assert ep.hits == 4 and ep.sources == ["crawl", "js"] and ep.statuses == [200]
    assert ep.content_types == ["application/json"] and JWT not in ep.example_url
    params = {p.name: p for p in s.query(Parameter).filter_by(endpoint_id=ep.id)}
    assert params["token"].examples == ["***"] and params["q"].examples == ["apple"]
    assert set(ep.classification["categories"]) == {"object_access", "user_data"}
    cell = s.query(RoleAccess).filter_by(endpoint_id=ep.id).one()
    assert (cell.role, cell.account, cell.observed, cell.status) == ("user", "alice", "allowed", 200)


def test_openapi_template_wins_and_graphql_operations(s):
    e = _eng(s)
    m = ModelMerger(s, e.id)
    m.add_endpoint(EndpointOut(method="GET", url="http://localhost:5002/users/v1/{username}",
                               path_template="/users/v1/{username}", source="openapi"))
    m.add_endpoint(EndpointOut(method="GET", url="http://localhost:5002/users/v1/name1", source="crawl",
                               status=200, role="anonymous"))
    for op in ("pastes", "users"):
        m.add_endpoint(EndpointOut(method="QUERY", url="http://localhost:5013/graphql", path_template="/graphql",
                                   api_type="graphql", source="graphql", operation=op,
                                   params=[ParamOut(name="limit", location="graphql_var", type="integer")]))
    s.commit()
    eps = eps_of(s, e.id)
    assert ("GET", "/users/v1/{username}", "") in eps and ("GET", "/users/v1/name1", "") not in eps
    assert eps[("GET", "/users/v1/{username}", "")].sources == ["crawl", "openapi"]
    assert ("QUERY", "/graphql", "pastes") in eps and ("QUERY", "/graphql", "users") in eps
    assert "graphql" in eps[("QUERY", "/graphql", "pastes")].classification["categories"]


def test_cardinality_collapse_merges_rows(s):
    e = _eng(s)
    m = ModelMerger(s, e.id)
    for i in range(7):
        m.add_endpoint(EndpointOut(method="GET", url=f"http://localhost:5002/books/v1/bookTitle{i}",
                                   source="crawl", status=200 if i else 401, role="user", account="bob"))
    m.add_endpoint(EndpointOut(method="GET", url="http://localhost:5002/books/v1", source="crawl"))
    assert m.collapse() == 6
    s.commit()
    eps = eps_of(s, e.id)
    assert set(eps) == {("GET", "/books/v1/{param}", ""), ("GET", "/books/v1", "")}
    grouped = eps[("GET", "/books/v1/{param}", "")]
    assert grouped.hits == 7 and grouped.statuses == [200, 401]
    cell = s.query(RoleAccess).filter_by(endpoint_id=grouped.id).one()
    assert cell.observed == "allowed"      # most permissive observation kept


def test_bridge_from_assets_and_workflow_masking(s):
    e = _eng(s)
    assets = [
        AssetOut(kind="endpoint", value="GET x", data={"method": "GET", "url": f"{B}/rest/basket/6",
                                                       "source": "crawl", "role": "user", "account": "alice",
                                                       "status": 403, "in_scope": True, "extra": 1}),
        AssetOut(kind="endpoint", value="GET y", data={"method": "GET", "url": "http://evil/x", "source": "crawl",
                                                       "in_scope": False}),
        AssetOut(kind="endpoint", value="bad", data={"method": "GET", "url": f"{B}/a", "source": "telepathy"}),
        AssetOut(kind="workflow", value="checkout (alice)", data={
            "name": "checkout", "source": "recorded", "role": "user", "account": "alice",
            "states": [{"id": "S0"}], "steps": [{"index": 1, "method": "POST", "url": f"{B}/rest/user/login",
                                                 "body_example": {"email": "a@b.c", "password": "x"}}]}),
        AssetOut(kind="technology", value="Express"),
    ]
    eps, wfs, errors = from_assets(assets)
    assert len(eps) == 1 and len(wfs) == 1 and len(errors) == 1 and "telepathy" not in eps[0].url
    m = ModelMerger(s, e.id)
    m.add_endpoint(eps[0])
    m.add_workflow(wfs[0])
    m.add_workflow(wfs[0])               # same name + account: updated, not duplicated
    s.commit()
    cell = s.query(RoleAccess).one_or_none() if False else \
        s.query(RoleAccess).join(Endpoint, RoleAccess.endpoint_id == Endpoint.id).filter(
            Endpoint.engagement_id == e.id).one()
    assert cell.observed == "denied"
    w = s.query(Workflow).filter_by(engagement_id=e.id).one()
    assert w.steps[0]["body_example"] == {"email": "a@b.c", "password": "***"}
    assert w.data["states"] == [{"id": "S0"}]


@pytest.fixture
def client(monkeypatch):
    def sync_dispatch(name, arg):
        {"classify_endpoints": tasks._classify_endpoints}[name](arg)
    monkeypatch.setattr(tasks, "dispatch", sync_dispatch)
    with TestClient(app) as c:
        yield c
    set_llm(None)


def test_api_endpoints_classify_override_and_matrix(client):
    with SessionLocal() as s:
        e = _eng(s, "api-model")
        m = ModelMerger(s, e.id)
        m.add_endpoint(EndpointOut(method="GET", url=f"{B}/rest/languages", source="crawl"))
        m.add_endpoint(EndpointOut(method="GET", url=f"{B}/rest/admin/application-version", source="crawl",
                                   status=200, role="user", account="alice"))
        m.add_workflow(WorkflowOut(name="checkout", steps=[{"index": 1}]))
        s.commit()
        eid = e.id

    eps = client.get(f"/api/engagements/{eid}/endpoints").json()
    by_path = {x["path_template"]: x for x in eps}
    assert by_path["/rest/languages"]["classification"] is None
    assert by_path["/rest/admin/application-version"]["classification"]["source"] == "rules"

    set_llm(FakeLLM({"results": [{"id": 0, "categories": ["other"], "confidence": 0.8, "reason": "i18n"}]}))
    assert client.post(f"/api/engagements/{eid}/endpoints/classify").status_code == 202
    eps = {x["path_template"]: x for x in client.get(f"/api/engagements/{eid}/endpoints").json()}
    assert eps["/rest/languages"]["classification"]["source"] == "llm"
    calls = client.get(f"/api/engagements/{eid}/llm-calls").json()["calls"]
    assert calls[0]["purpose"] == "endpoint_classification"

    lid = eps["/rest/languages"]["id"]
    r = client.put(f"/api/endpoints/{lid}/classification", json={"categories": ["debug"], "note": "checked"})
    assert r.json()["classification"]["source"] == "human"
    assert client.put(f"/api/endpoints/{lid}/classification", json={"categories": ["root"]}).status_code == 422
    client.post(f"/api/engagements/{eid}/endpoints/classify")       # human value is kept
    eps = {x["path_template"]: x for x in client.get(f"/api/engagements/{eid}/endpoints").json()}
    assert eps["/rest/languages"]["classification"]["categories"] == ["debug"]

    cell = eps["/rest/admin/application-version"]["access"][0]
    assert client.put(f"/api/role-access/{cell['id']}", json={"expected": "maybe"}).status_code == 422
    client.put(f"/api/role-access/{cell['id']}", json={"expected": "denied"})
    sus = client.get(f"/api/engagements/{eid}/role-matrix/suspicious").json()
    assert sus == [{"endpoint_id": eps["/rest/admin/application-version"]["id"], "method": "GET",
                    "path_template": "/rest/admin/application-version", "role": "user", "account": "alice",
                    "status": 200}]
    wfs = client.get(f"/api/engagements/{eid}/workflows").json()
    assert wfs[0]["name"] == "checkout"
