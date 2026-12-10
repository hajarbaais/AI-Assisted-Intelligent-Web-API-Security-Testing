"""Member A - Sprint 2: GraphQL discovery (introspection, inference, IDE)."""
import json

from werkzeug.wrappers import Response

from warden.plugins.recon.graphql_discovery import (GraphQLDiscovery, names_from_errors,
                                                    operations_from_schema, unwrap)

from test_recon_part1 import make_ctx


def T(kind, name=None, of=None):
    return {"kind": kind, "name": name, "ofType": of}


SCHEMA = {
    "queryType": {"name": "Query"}, "mutationType": {"name": "Mutations"}, "subscriptionType": None,
    "types": [
        {"kind": "OBJECT", "name": "Query", "fields": [
            {"name": "pastes", "isDeprecated": False, "type": T("LIST", of=T("OBJECT", "PasteObject")),
             "args": [{"name": "public", "type": T("SCALAR", "Boolean")},
                      {"name": "limit", "type": T("SCALAR", "Int")},
                      {"name": "filter", "type": T("SCALAR", "String")}]},
            {"name": "systemHealth", "isDeprecated": False, "type": T("SCALAR", "String"), "args": []},
        ]},
        {"kind": "OBJECT", "name": "Mutations", "fields": [
            {"name": "importPaste", "isDeprecated": False, "type": T("OBJECT", "ImportPaste"),
             "args": [{"name": "host", "type": T("NON_NULL", of=T("SCALAR", "String"))},
                      {"name": "port", "type": T("SCALAR", "Int")},
                      {"name": "scheme", "type": T("NON_NULL", of=T("ENUM", "Scheme"))}]},
            {"name": "uploadPaste", "isDeprecated": True, "type": T("OBJECT", "UploadPaste"),
             "args": [{"name": "file", "type": T("NON_NULL", of=T("SCALAR", "Upload"))},
                      {"name": "filter", "type": T("INPUT_OBJECT", "PasteFilter")}]},
        ]},
        {"kind": "ENUM", "name": "Scheme", "fields": None},
        {"kind": "INPUT_OBJECT", "name": "PasteFilter", "fields": None},
    ],
}


def test_unwrap():
    assert unwrap(T("NON_NULL", of=T("LIST", of=T("NON_NULL", of=T("SCALAR", "ID"))))) == ("ID", True, True)
    assert unwrap(T("SCALAR", "Int")) == ("Int", False, False)


def test_operations_from_schema():
    ops = {(o["method"], o["operation"]): o for o in operations_from_schema(SCHEMA, "http://x/graphql", "/graphql")}
    assert set(ops) == {("QUERY", "pastes"), ("QUERY", "systemHealth"),
                        ("MUTATION", "importPaste"), ("MUTATION", "uploadPaste")}
    imp = {p["name"]: p for p in ops[("MUTATION", "importPaste")]["params"]}
    assert imp["host"] == {"name": "host", "location": "graphql_var", "type": "string", "required": True,
                           "example": None}
    assert imp["port"]["type"] == "integer" and imp["scheme"]["type"] == "string"     # enum -> string
    up = {p["name"]: p for p in ops[("MUTATION", "uploadPaste")]["params"]}
    assert up["file"]["type"] == "file" and up["filter"]["type"] == "object"
    assert ops[("MUTATION", "uploadPaste")]["deprecated"] is True
    assert ops[("QUERY", "pastes")]["returns"] == "[PasteObject]"
    assert all(o["api_type"] == "graphql" and o["path_template"] == "/graphql" for o in ops.values())


def test_names_from_errors_apollo_and_graphql_core_styles():
    payload = {"errors": [
        {"message": 'Cannot query field "pastezz" on type "Query". Did you mean "pastes", "paste", or "readAndBurn"?'},
        {"message": "Cannot query field 'userzz' on type 'Query'. Did you mean 'users'?"},
        {"message": "Field 'systemHealth' must have a selection of subfields."},
        {"message": "Syntax Error: Unexpected Name"},
    ]}
    assert names_from_errors(payload) == {"pastes", "paste", "readAndBurn", "users", "systemHealth"}


def _gql_server(introspection: bool, ide: bool = True):
    def handler(request):
        if request.method == "GET":
            if ide and "text/html" in request.headers.get("Accept", ""):
                return Response("<html><title>GraphiQL</title><div id=graphiql></div></html>", content_type="text/html")
            return Response("not found", status=404)
        body = json.loads(request.data or b"{}")
        if isinstance(body, list):                      # batching supported
            return Response(json.dumps([{"data": {"__typename": "Query"}}] * len(body)), content_type="application/json")
        q = body.get("query", "")
        if "__schema" in q:
            if introspection:
                return Response(json.dumps({"data": {"__schema": SCHEMA}}), content_type="application/json")
            return Response(json.dumps({"errors": [{"message": "GraphQL introspection is not allowed"}]}),
                            status=400, content_type="application/json")
        if "__typename" in q:
            return Response(json.dumps({"data": {"__typename": "Query"}}), content_type="application/json")
        errs = []
        if q.startswith("query") and "pastezz" in q:
            errs.append({"message": 'Cannot query field "pastezz" on type "Query". Did you mean "pastes" or "paste"?'})
        if q.startswith("query") and "systemHealthzz" in q:
            errs.append({"message": 'Cannot query field "systemHealthzz" on type "Query". Did you mean "systemHealth"?'})
        if q.startswith("mutation") and "importPastezz" in q:
            errs.append({"message": "Cannot query field 'importPastezz' on type 'Mutations'. Did you mean 'importPaste'?"})
        return Response(json.dumps({"errors": errs or [{"message": "Cannot query field"}]}), status=400,
                        content_type="application/json")
    return handler


def test_plugin_with_introspection(httpserver):
    httpserver.expect_request("/").respond_with_data("ok")
    httpserver.expect_request("/graphql").respond_with_handler(_gql_server(introspection=True))
    ctx, t = make_ctx(httpserver.port)
    res = GraphQLDiscovery().run(t, ctx)
    values = {a.value for a in res.assets}
    url = f"{t.base_url}/graphql"
    assert f"POST {url}" in values and f"MUTATION {url}#importPaste" in values and f"QUERY {url}#pastes" in values
    titles = [f.title for f in res.findings]
    assert "GraphQL introspection enabled" in titles and "GraphQL IDE exposed (GraphiQL / Playground)" in titles
    gql = [a for a in res.assets if a.value == f"POST {url}"][0]
    assert gql.data["batching"] is True


def test_plugin_infers_schema_when_introspection_is_off(httpserver):
    httpserver.expect_request("/").respond_with_data("ok")
    httpserver.expect_request("/graphql").respond_with_handler(_gql_server(introspection=False, ide=False))
    ctx, t = make_ctx(httpserver.port)
    res = GraphQLDiscovery().run(t, ctx)
    ops = {(a.data["method"], a.data["operation"]) for a in res.assets if a.data.get("operation")}
    assert ops == {("QUERY", "pastes"), ("QUERY", "paste"), ("QUERY", "systemHealth"), ("MUTATION", "importPaste")}
    assert all(a.data["inferred"] for a in res.assets if a.data.get("operation"))
    titles = [f.title for f in res.findings]
    assert titles == ["GraphQL field suggestions leak the schema"]
    n_probe = sum(1 for req, _ in httpserver.log if req.method == "POST")
    assert n_probe < 25                                     # bounded number of requests


def test_no_graphql_nothing_reported(httpserver):
    httpserver.expect_request("").respond_with_data("<html>shop</html>", content_type="text/html")
    ctx, t = make_ctx(httpserver.port)
    res = GraphQLDiscovery().run(t, ctx)
    assert res.assets == [] and res.findings == []
