"""Member A - Sprint 2: SPA service calls and routes from minified JS (Angular style, as in Juice Shop)."""
from warden.plugins.recon.js_harvest import find_endpoints, find_service_calls, find_spa_routes

MINIFIED = (
    "var a=class{hostServer=L$.hostServer;host=this.hostServer+`/rest/products`;"
    "get(t){return this.http.get(`${this.host}/${t}/reviews`).pipe()}"
    "patch(t){return this.http.patch(this.host+`/reviews`,t).pipe()}"
    "like(t){return this.http.post(this.host+'/reviews',{id:t})}};"
    "var b=class{host=this.hostServer+\"/api/BasketItems\";find(t){return this.http.get(this.host+\"/\"+t)}"
    "put(t,i){return this.http.put<Item>(`${this.host}/${t}`,i)}del(t){return this.http.delete(this.host+`/${t}`)}"
    "all(){return this.http.get(this.host)}other(){return this.http.get(this.elsewhere+`/x`)}};"
    "uploader=new Us({url:L$.hostServer+`/file-upload`,authToken:`Bearer x`});"
    "const r=[{path:`administration`,component:og,canActivate:[M]},{path:`address/edit/:addressId`,component:u},"
    "{path:`search`,component:s},{path:`**`,component:nf},{path:'',redirectTo:'home'}];"
)


def test_service_calls_join_base_and_suffix_with_method():
    calls = find_service_calls(MINIFIED)
    assert ("GET", "/rest/products/{id}/reviews") in calls
    assert ("PATCH", "/rest/products/reviews") in calls and ("POST", "/rest/products/reviews") in calls
    assert ("PUT", "/api/BasketItems/{id}") in calls and ("DELETE", "/api/BasketItems/{id}") in calls
    assert ("GET", "/api/BasketItems") in calls
    assert not any(p.endswith("/x") for _, p in calls)        # another variable: not this service


def test_calls_are_scoped_to_their_service():
    """The basket's this.host must not be joined with the products base path."""
    calls = find_service_calls(MINIFIED)
    assert not any(p.startswith("/rest/products/") and "Basket" in p for _, p in calls)
    assert ("GET", "/rest/products") not in calls             # products service never calls bare this.host


def test_spa_routes():
    routes = find_spa_routes(MINIFIED)
    assert routes == {"administration", "address/edit/{addressId}", "search"}   # '**' and '' dropped


def test_url_property_endpoint():
    assert "/file-upload" in find_endpoints(MINIFIED)
