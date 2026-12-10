"""Member A - Sprint 2: OpenAPI / Swagger import."""
import json

from warden.plugins.recon.openapi_import import (OpenApiImport, embedded_spec, load_spec,
                                                 parse_operations)

from test_recon_part1 import make_ctx

OAS3 = {
    "openapi": "3.0.1", "info": {"title": "VAmPI", "version": "0.1"}, "servers": [{"url": ""}],
    "security": [{"bearerAuth": []}],
    "components": {
        "parameters": {"Username": {"name": "username", "in": "path", "required": True,
                                    "schema": {"type": "string", "example": "name1"}}},
        "schemas": {"Login": {"type": "object", "required": ["username", "password"],
                              "properties": {"username": {"type": "string", "example": "name1"},
                                             "password": {"type": "string", "example": "pass1"}}}},
    },
    "paths": {
        "/users/v1/login": {"post": {"security": [], "requestBody": {"content": {"application/json": {
            "schema": {"$ref": "#/components/schemas/Login"}}}}}},
        "/users/v1/{username}": {
            "parameters": [{"$ref": "#/components/parameters/Username"}],
            "get": {"operationId": "get_by_username", "summary": "Get user"},
            "delete": {"deprecated": True},
        },
        "/books/v1": {"get": {"parameters": [{"name": "limit", "in": "query",
                                               "schema": {"type": "integer", "default": 10}}]}},
    },
}

SWAGGER2 = {
    "swagger": "2.0", "info": {"title": "Old API"}, "host": "localhost:{port}", "basePath": "/api/v1",
    "schemes": ["http"], "consumes": ["application/json"],
    "definitions": {"Order": {"properties": {"productId": {"type": "integer"}, "qty": {"type": "integer"}}}},
    "paths": {
        "/orders": {"post": {"parameters": [{"name": "body", "in": "body",
                                              "schema": {"$ref": "#/definitions/Order"}}]}},
        "/upload": {"post": {"consumes": ["multipart/form-data"],
                             "parameters": [{"name": "file", "in": "formData", "type": "file"}]}},
    },
}


def test_load_spec_accepts_json_and_yaml_rejects_others():
    assert load_spec(json.dumps(OAS3))["info"]["title"] == "VAmPI"
    assert load_spec("openapi: 3.0.0\ninfo: {title: y}\npaths:\n  /a:\n    get: {}\n")["paths"]
    assert load_spec('{"hello": "world"}') is None
    assert load_spec("<html>not a spec</html>") is None


def test_parse_oas3_with_refs_security_and_examples():
    eps = {(e["method"], e["path_template"]): e for e in parse_operations(OAS3, "http://localhost:5002/openapi.json")}
    assert set(eps) == {("POST", "/users/v1/login"), ("GET", "/users/v1/{username}"),
                        ("DELETE", "/users/v1/{username}"), ("GET", "/books/v1")}
    login = eps[("POST", "/users/v1/login")]
    assert login["url"] == "http://localhost:5002/users/v1/login" and login["source"] == "openapi"
    assert login["auth_required"] is False and login["content_type"] == "application/json"
    p = {x["name"]: x for x in login["params"]}
    assert p["username"]["location"] == "body" and p["username"]["required"] is True
    assert p["username"]["example"] == "name1"
    assert p["password"]["example"] is None                     # never keep example passwords
    user = eps[("GET", "/users/v1/{username}")]
    assert user["params"][0] == {"name": "username", "location": "path", "type": "string",
                                 "required": True, "example": "name1"}
    assert user["auth_required"] is True and user["operation_id"] == "get_by_username"
    assert eps[("DELETE", "/users/v1/{username}")]["deprecated"] is True
    assert eps[("GET", "/books/v1")]["params"][0]["example"] == "10"


def test_parse_swagger2_host_basepath_body_formdata():
    doc = json.loads(json.dumps(SWAGGER2).replace("{port}", "8080"))
    eps = {e["path_template"]: e for e in parse_operations(doc, "http://localhost:8080/swagger.json")}
    order = eps["/api/v1/orders"]
    assert order["url"] == "http://localhost:8080/api/v1/orders"
    assert {x["name"] for x in order["params"]} == {"productId", "qty"}
    up = eps["/api/v1/upload"]
    assert up["params"][0]["type"] == "file" and up["params"][0]["location"] == "body"
    assert up["content_type"] == "multipart/form-data"


def test_embedded_spec_in_swagger_ui_init():
    js = 'window.onload = function() {\n var options = {\n  "swaggerDoc": ' + json.dumps(
        {"openapi": "3.0.0", "servers": [{"url": "/b2b/v2"}], "paths": {"/orders": {"post": {}}}}) + \
        ',\n  "customOptions": {}\n };\n}'
    doc = embedded_spec(js)
    eps = parse_operations(doc, "http://localhost:3000/api-docs/swagger-ui-init.js")
    assert [(e["method"], e["url"], e["path_template"]) for e in eps] == \
        [("POST", "http://localhost:3000/b2b/v2/orders", "/b2b/v2/orders")]


def test_plugin_finds_spec_on_well_known_path(httpserver):
    httpserver.expect_request("/").respond_with_data("ok")
    httpserver.expect_request("/openapi.json").respond_with_json(OAS3)
    ctx, t = make_ctx(httpserver.port)
    res = OpenApiImport().run(t, ctx)
    eps = [a for a in res.assets if a.kind == "endpoint"]
    assert len(eps) == 4 and all(a.data["in_scope"] for a in eps)
    assert f"GET {t.base_url}/users/v1/{{username}}" in {a.value for a in eps}
    f = res.findings[0]
    assert f.title == "API specification publicly accessible: VAmPI" and f.owasp == ["API9:2023"]
    assert "DELETE /users/v1/{username}" in f.description            # deprecated op reported


def test_plugin_reads_spec_embedded_in_swagger_ui(httpserver):
    """Juice Shop case: no JSON file, the spec is inside /api-docs/swagger-ui-init.js."""
    js = 'var options = {"swaggerDoc": ' + json.dumps(
        {"openapi": "3.0.0", "info": {"title": "NextGen B2B API"}, "servers": [{"url": "/b2b/v2"}],
         "paths": {"/orders": {"post": {"requestBody": {"content": {"application/json": {"schema": {
             "properties": {"cid": {"type": "string"}, "orderLines": {"type": "array"}}}}}}}}}}) + "};"
    httpserver.expect_request("/").respond_with_data("ok")
    httpserver.expect_request("/api-docs/").respond_with_data(
        '<html><title>Swagger UI</title><script src="./swagger-ui-init.js"></script></html>', content_type="text/html")
    httpserver.expect_request("/api-docs/swagger-ui-init.js").respond_with_data(js)
    ctx, t = make_ctx(httpserver.port)
    res = OpenApiImport().run(t, ctx)
    ep = [a for a in res.assets if a.kind == "endpoint"][0]
    assert ep.value == f"POST {t.base_url}/b2b/v2/orders"
    assert {p["name"] for p in ep.data["params"]} == {"cid", "orderLines"}
    assert res.findings[0].title.endswith("NextGen B2B API")


def test_out_of_scope_server_is_marked_and_never_called(httpserver):
    spec = dict(OAS3, servers=[{"url": "https://api.other-company.com/v1"}])
    httpserver.expect_request("/").respond_with_data("ok")
    httpserver.expect_request("/openapi.json").respond_with_json(spec)
    ctx, t = make_ctx(httpserver.port)
    res = OpenApiImport().run(t, ctx)
    eps = [a for a in res.assets if a.kind == "endpoint"]
    assert eps and not any(a.data["in_scope"] for a in eps)
    assert not any("other-company" in a[2] for a in ctx.audit)      # documentation read, API never called


def test_no_spec_no_result(httpserver):
    httpserver.expect_request("").respond_with_data("not found", status=404)
    ctx, t = make_ctx(httpserver.port)
    ctx._home_cache = {t.base_url: object()}                       # host considered live
    res = OpenApiImport().run(t, ctx)
    assert res.assets == [] and res.findings == []
