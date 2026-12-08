"""normalize_path on real lab paths (cases from Member A's review of ADR-004)."""
import pytest

from warden.appmodel.normalize import collapse_cardinality, match_template, normalize_path


@pytest.mark.parametrize("path, expected", [
    ("/api/Products/24", "/api/Products/{id}"),
    ("/rest/basket/6", "/rest/basket/{id}"),
    ("/identity/api/v2/vehicle/4bae9968-ec7f-4de3-a3a0-ba1b2ab5e5e5/location",
     "/identity/api/v2/vehicle/{uuid}/location"),
    ("/rest/track-order/5267-f73dcd000abcc353", "/rest/track-order/{id}"),
    ("/community/api/v2/community/posts/kWEvtL5yHE5NYbWbeHjKUe", "/community/api/v2/community/posts/{id}"),
    ("/reports/2026-12-08", "/reports/{date}"),
    ("/users/alice%40shopai.lab", "/users/{email}"),
    ("/files/a3f9c2e1b7d4e8f0", "/files/{hash}"),
    ("/reset/Zx81kQp0aLm2Nb7Vc4Xr9Ts1Uy6We3Qd", "/reset/{token}"),
    ("http://localhost:3000/api/Users/42?x=1", "/api/Users/{id}"),
    # no false positives
    ("/rest/2fa/verify", "/rest/2fa/verify"),
    ("/api/v2/users", "/api/v2/users"),
    ("/rest/user/change-password", "/rest/user/change-password"),
    ("/users/v1/name1", "/users/v1/name1"),
    ("/api/Users/{id}", "/api/Users/{id}"),
    ("/", "/"),
])
def test_normalize_path(path, expected):
    assert normalize_path(path) == expected


def test_openapi_template_wins():
    templates = ["/users/v1/{username}", "/users/v1/{username}/email", "/users/v1/_debug"]
    assert match_template("/users/v1/name1", templates) == "/users/v1/{username}"
    assert match_template("/users/v1/name1/email", templates) == "/users/v1/{username}/email"
    assert match_template("/users/v1/_debug", templates) == "/users/v1/_debug"      # literal is more specific
    assert match_template("/books/v1", templates) is None


def test_cardinality_groups_names():
    paths = [f"/books/v1/bookTitle{i}" for i in range(8)] + ["/books/v1", "/users/v1/login",
                                                              "/users/v1/register"]
    m = collapse_cardinality(paths, threshold=5)
    assert all(m[f"/books/v1/bookTitle{i}"] == "/books/v1/{param}" for i in range(8))
    assert "/users/v1/login" not in m and "/books/v1" not in m
    assert collapse_cardinality([f"/a/{i}x" for i in range(5)], threshold=5) == {}
