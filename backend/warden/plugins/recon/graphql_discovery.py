"""GraphQL discovery (Member A, Sprint 2) - WSTG-APIT-01, API8:2023 / API9:2023.

1. Detection: '{__typename}' (reads nothing) on common GraphQL paths and on
   endpoint assets that mention graphql.
2. Introspection: the full schema -> one endpoint per operation
   (QUERY users, MUTATION login, ...), arguments as graphql_var params.
   Introspection enabled on a target is reported.
3. Introspection disabled: schema inference from error messages
   ("Cannot query field 'pastess'... Did you mean 'pastes'?") with a small
   word list, a few batched requests, bounded. Field suggestions are reported.
4. GraphiQL / Playground IDE exposed: reported.

Only read-only meta queries are sent; no operation of the target is executed.
Endpoints use the ADR-004 EndpointOut shape + the proposed `operation` field
(see ADR-004 review), returned as endpoint assets until contract v2 lands.
"""
from __future__ import annotations

import re
from urllib.parse import urljoin

import httpx

from warden.core.http import OutOfScopeError
from warden.core.plugin import AssetOut, Context, Plugin, PluginMeta, PluginResult, Target, register
from warden.plugins.recon._common import evidence, finding, home, is_live

GQL_PATHS = ["/graphql", "/api/graphql", "/graphql/v1", "/v1/graphql", "/gql", "/query", "/graphql/console"]
IDE_RE = re.compile(r"graphiql|graphql-playground|GraphQLPlayground|apollo-sandbox|altair", re.I)

INTROSPECTION = """query IntrospectionQuery { __schema {
  queryType { name } mutationType { name } subscriptionType { name }
  types { kind name
    fields(includeDeprecated: true) { name isDeprecated
      args { name type { ...T } }
      type { ...T } } } } }
fragment T on __Type { kind name ofType { kind name ofType { kind name ofType { kind name ofType { kind name } } } } }"""

# common root field names, used only when introspection is disabled
WORDS = ["user", "users", "me", "viewer", "account", "accounts", "profile", "login", "logout", "register",
         "signup", "token", "refreshToken", "password", "resetPassword", "admin", "admins", "role", "roles",
         "order", "orders", "product", "products", "item", "items", "cart", "basket", "payment", "payments",
         "invoice", "invoices", "post", "posts", "paste", "pastes", "comment", "comments", "message",
         "messages", "file", "files", "upload", "uploadFile", "search", "node", "nodes", "settings", "config",
         "system", "systemHealth", "systemDiagnostics", "debug", "health", "version", "audit", "audits",
         "log", "logs", "createUser", "updateUser", "deleteUser", "createPost", "createPaste", "deletePaste",
         "importPaste", "editPaste", "owner", "owners", "customer", "customers", "employee", "employees"]
BATCH = 12
SUGGEST_RE = re.compile(r"[Dd]id you mean (.+?)\?")
QUOTED_RE = re.compile(r"[\"'“”]([_A-Za-z][_0-9A-Za-z]*)[\"'“”]")
SUBFIELDS_RE = re.compile(r"[Ff]ield [\"']([_A-Za-z]\w*)[\"'] (?:of type|must have)")
SCALARS = {"String": "string", "ID": "string", "Int": "integer", "Float": "number", "Boolean": "boolean",
           "Upload": "file", "DateTime": "string", "JSON": "object"}


def unwrap(t: dict | None) -> tuple[str, bool, bool]:
    """GraphQL type ref -> (named type, required, is_list)."""
    required = is_list = False
    first = True
    while t and t.get("kind") in ("NON_NULL", "LIST"):
        if t["kind"] == "NON_NULL" and first:
            required = True
        if t["kind"] == "LIST":
            is_list = True
        first = False
        t = t.get("ofType")
    return (t or {}).get("name") or "?", required, is_list


def param_type(name: str, kind_of: dict[str, str], is_list: bool) -> str:
    if is_list:
        return "array"
    if name in SCALARS:
        return SCALARS[name]
    return "string" if kind_of.get(name) == "ENUM" else "object" if kind_of.get(name) == "INPUT_OBJECT" else "unknown"


def operations_from_schema(schema: dict, url: str, path: str) -> list[dict]:
    """Introspection result (__schema) -> ADR-004 EndpointOut dicts, one per root field."""
    types = {t["name"]: t for t in schema.get("types") or [] if t.get("name")}
    kind_of = {n: t.get("kind") for n, t in types.items()}
    out = []
    for kind, root in (("QUERY", "queryType"), ("MUTATION", "mutationType"), ("SUBSCRIPTION", "subscriptionType")):
        rname = (schema.get(root) or {}).get("name")
        for f in (types.get(rname) or {}).get("fields") or []:
            params = []
            for a in f.get("args") or []:
                tname, req, lst = unwrap(a.get("type"))
                params.append({"name": a["name"], "location": "graphql_var",
                               "type": param_type(tname, kind_of, lst), "required": req, "example": None})
            rtype, _, rlist = unwrap(f.get("type"))
            out.append({"method": kind, "url": url, "path_template": path, "api_type": "graphql",
                        "source": "graphql", "operation": f["name"], "params": params, "status": None,
                        "content_type": "application/json", "role": None, "account": None, "auth_required": None,
                        "returns": f"[{rtype}]" if rlist else rtype, "deprecated": bool(f.get("isDeprecated")),
                        "inferred": False})
    return out


def names_from_errors(payload: dict) -> set[str]:
    """Real field names leaked by error messages (suggestions, 'must have a selection of subfields')."""
    names = set()
    for e in (payload or {}).get("errors") or []:
        msg = str(e.get("message", ""))
        for m in SUGGEST_RE.finditer(msg):
            names |= set(QUOTED_RE.findall(m.group(1)))
        names |= set(SUBFIELDS_RE.findall(msg))
    return names


@register
class GraphQLDiscovery(Plugin):
    meta = PluginMeta(id="recon.graphql", name="GraphQL discovery", category="recon",
                      wstg=("WSTG-APIT-01", "WSTG-INFO-06"),
                      description="Detects GraphQL, imports the schema (introspection or inference from "
                                  "error suggestions), flags introspection, suggestions and exposed IDEs.")

    def applies_to(self, target: Target, ctx: Context) -> bool:
        return is_live(target, ctx)

    def _post(self, ctx: Context, url: str, query) -> tuple[httpx.Response | None, dict | list | None]:
        if not ctx.http.guard.check(url, "POST").allowed:
            return None, None
        body = query if isinstance(query, list) else {"query": query}
        try:
            r = ctx.http.request("POST", url, plugin=self.meta.id, json=body, follow=False,
                                 headers={"Accept": "application/json"}, max_bytes=3_000_000)
        except (OutOfScopeError, httpx.HTTPError):
            return None, None
        try:
            return r, r.json()
        except ValueError:
            return r, None

    def _is_graphql(self, payload) -> bool:
        return isinstance(payload, dict) and (
            (isinstance(payload.get("data"), dict) and "__typename" in payload["data"])
            or (isinstance(payload.get("errors"), list) and bool(payload["errors"])
                and isinstance(payload["errors"][0], dict) and "message" in payload["errors"][0]))

    def _candidates(self, target: Target, ctx: Context) -> list[str]:
        urls = [target.base_url + p for p in GQL_PATHS]
        for a in ctx.assets:
            v = a.value.split(" ", 1)[-1].split("#")[0]
            if a.kind in ("endpoint", "path") and v.startswith(target.base_url) and "graphql" in v.lower():
                urls.append(v.split("?")[0])
        return list(dict.fromkeys(urls))

    def run(self, target: Target, ctx: Context) -> PluginResult:
        res = PluginResult()
        if home(target, ctx, self.meta.id) is None:
            return res
        found: list[str] = []
        for url in self._candidates(target, ctx):
            r, payload = self._post(ctx, url, "query { __typename }")
            if r is not None and self._is_graphql(payload):
                found.append(str(r.url))
        for url in dict.fromkeys(found):
            self._analyse(url, target, ctx, res)
        return res

    def _analyse(self, url: str, target: Target, ctx: Context, res: PluginResult) -> None:
        path = "/" + url.split("://", 1)[1].split("/", 1)[1] if url.count("/") > 2 else "/"
        gql_asset = AssetOut(kind="endpoint", value=f"POST {url}",
                             data={"method": "POST", "url": url, "path_template": path, "api_type": "graphql",
                                   "source": "graphql", "params": [], "status": None, "content_type": None,
                                   "role": None, "account": None, "auth_required": None, "operation": None,
                                   "in_scope": True, "graphql_endpoint": True})
        res.assets.append(gql_asset)
        r, payload = self._post(ctx, url, INTROSPECTION)
        schema = (payload or {}).get("data", {}).get("__schema") if isinstance(payload, dict) else None
        ops: list[dict] = []
        if isinstance(schema, dict) and schema.get("types"):
            ops = operations_from_schema(schema, url, path)
            res.findings.append(finding(
                "GraphQL introspection enabled", "low", url,
                f"The introspection query returns the full schema ({len(ops)} root operations). Anyone can "
                "list every query, mutation and argument, including internal or admin ones.",
                wstg=["WSTG-APIT-01"], cwe=[200], owasp=["API8:2023"],
                remediation="Disable introspection in production (e.g. Apollo 'introspection: false', "
                            "graphene/graphql-core validation rule NoSchemaIntrospectionCustomRule).",
                evidence_=[evidence(r, "introspection")], data={"operations": len(ops)}))
        else:
            ops = self._infer(url, path, ctx, res)
        for op in ops:
            op["in_scope"] = True
            res.assets.append(AssetOut(kind="endpoint", value=f"{op['method']} {url}#{op['operation']}", data=op))
        # GraphQL IDE (GraphiQL / Playground) served to browsers?
        for ide in dict.fromkeys([url, target.base_url + "/graphiql", target.base_url + "/playground"]):
            if not ctx.http.guard.check(ide).allowed:
                continue
            try:
                g = ctx.http.get(ide, plugin=self.meta.id, headers={"Accept": "text/html"}, max_bytes=300_000)
            except (OutOfScopeError, httpx.HTTPError):
                continue
            if g.status_code == 200 and "html" in g.headers.get("content-type", "") and IDE_RE.search(g.text):
                res.findings.append(finding(
                    "GraphQL IDE exposed (GraphiQL / Playground)", "low", str(g.url),
                    "An interactive GraphQL console is served to any visitor, which makes exploring and "
                    "attacking the API easy.",
                    wstg=["WSTG-CONF-05"], cwe=[200], owasp=["API8:2023"],
                    remediation="Do not serve GraphiQL/Playground in production, or put it behind authentication.",
                    evidence_=[evidence(g, "GraphQL IDE")]))
                res.assets.append(AssetOut(kind="path", value=str(g.url), data={"exposed": "GraphQL IDE",
                                                                              "in_scope": True}))
                break
        # batching support: recorded for the Sprint 5 resource-consumption tests (no load generated here)
        _, batch = self._post(ctx, url, [{"query": "query { __typename }"}, {"query": "query { __typename }"}])
        gql_asset.data["batching"] = isinstance(batch, list) and len(batch) == 2
        if ctx.log:
            ctx.log(f"{url}: GraphQL with {len(ops)} operations ({'introspection' if ops and not ops[0]['inferred'] else 'inferred'})")

    def _infer(self, url: str, path: str, ctx: Context, res: PluginResult) -> list[dict]:
        """Introspection off: collect real root field names from error messages."""
        leaked: dict[str, set[str]] = {"QUERY": set(), "MUTATION": set()}
        first_resp = None
        for kind, keyword in (("QUERY", "query"), ("MUTATION", "mutation")):
            for i in range(0, len(WORDS), BATCH):
                probe = " ".join(w + "zz" for w in WORDS[i:i + BATCH])      # unknown names -> suggestions
                r, payload = self._post(ctx, url, f"{keyword} {{ {probe} }}")
                if r is None or not isinstance(payload, dict):
                    continue
                names = names_from_errors(payload)
                if names and first_resp is None:
                    first_resp = r
                leaked[kind] |= names
        ops = []
        for kind, names in leaked.items():
            for n in sorted(names):
                ops.append({"method": kind, "url": url, "path_template": path, "api_type": "graphql",
                            "source": "graphql", "operation": n, "params": [], "status": None,
                            "content_type": "application/json", "role": None, "account": None,
                            "auth_required": None, "inferred": True})
        if ops:
            res.findings.append(finding(
                "GraphQL field suggestions leak the schema", "low", url,
                f"Introspection is disabled, but error messages suggest real field names ('Did you mean ...?'). "
                f"{len(ops)} operations were recovered this way: "
                + ", ".join(f"{o['method'].lower()} {o['operation']}" for o in ops[:15]) + ".",
                wstg=["WSTG-APIT-01"], cwe=[209], owasp=["API8:2023"],
                remediation="Disable field suggestions in production error messages (e.g. graphql-armor "
                            "'blockFieldSuggestion', or mask validation errors).",
                evidence_=[evidence(first_resp, "field suggestions", body=True)] if first_resp else [],
                data={"operations": [f"{o['method']} {o['operation']}" for o in ops]}))
        return ops
