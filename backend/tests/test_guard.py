from datetime import timedelta

import pytest

from warden.scope.guard import ScopeGuard

from conftest import lab_scope, now


@pytest.mark.parametrize("url", [
    "https://shopai.lab/",
    "http://shopai.lab/products?id=1",
    "https://x.api.shopai.lab/v1/orders",
    "https://a.b.api.shopai.lab/",
    "http://localhost:3000/rest/products",
    "http://192.168.56.20/",
    "https://SHOPAI.LAB./",
    "http://shopai.lab/admin/backupfiles",         # not under the excluded folder
])
def test_allowed(scope, url):
    assert ScopeGuard(scope).check(url).allowed, url


@pytest.mark.parametrize("url,why", [
    ("https://evil.com/", "not in scope"),
    ("https://shopai.lab.evil.com/", "not in scope"),
    ("https://api.shopai.lab/", "not in scope"),             # *.x does not match x itself
    ("https://mail.shopai.lab/", "out of scope"),
    ("https://sub.mail.shopai.lab/", "out of scope"),        # out-of-scope covers subdomains
    ("http://192.168.56.1/", "out of scope"),
    ("http://192.168.57.1/", "not in scope"),
    ("http://localhost:8080/", "not in scope"),              # wrong port
    ("http://localhost/", "not in scope"),
    ("ftp://shopai.lab/", "scheme"),
    ("http://shopai.lab@evil.com/", "credentials"),
    ("http://user:pw@shopai.lab/", "credentials"),
    ("http://shopai.lab/admin/backup", "excluded"),
    ("http://shopai.lab/admin/backup/db.zip", "excluded"),
    ("http://shopai.lab/ADMIN/Backup/", "excluded"),
    ("http://shopai.lab/x/../admin/backup", "excluded"),
    ("http://shopai.lab/%61dmin/backup", "excluded"),
    ("http://shopai.lab/admin%2fbackup", "excluded"),
    ("http://2130706433/", "not in scope"),                  # decimal IP trick
    ("not a url", "scheme"),
])
def test_blocked(scope, url, why):
    d = ScopeGuard(scope).check(url)
    assert not d.allowed, url
    assert why in d.reason, (url, d.reason)


def test_time_window():
    expired = lab_scope(valid_from=(now() - timedelta(days=3)).isoformat(),
                        valid_until=(now() - timedelta(days=1)).isoformat())
    assert "ended" in ScopeGuard(expired).check("https://shopai.lab/").reason
    future = lab_scope(valid_from=(now() + timedelta(days=1)).isoformat(),
                       valid_until=(now() + timedelta(days=3)).isoformat())
    assert "not started" in ScopeGuard(future).check("https://shopai.lab/").reason


def test_missing_window_blocks_everything():
    assert not ScopeGuard(lab_scope(valid_from=None)).check("https://shopai.lab/").allowed


def test_invalid_cidr_never_widens_scope():
    g = ScopeGuard(lab_scope(in_scope={"domains": [], "ips": ["not-an-ip", "0.0.0.0/abc"],
                                       "paths_excluded": []}))
    assert not g.check("http://10.0.0.1/").allowed


# --- Member A: encoding tricks on excluded paths (bug fix) ---
@pytest.mark.parametrize("url", [
    "http://shopai.lab/admin%252fbackup",            # double-encoded slash
    "http://shopai.lab/%2561dmin/backup",            # double-encoded letter
    "http://shopai.lab/x/%252e%252e/admin/backup",   # double-encoded ../
    "http://shopai.lab/admin%25252fbackup",          # triple-encoded slash
    "http://shopai.lab/admin/backup;jsessionid=1",   # path parameter (Tomcat/Spring)
    "http://shopai.lab/admin;x=1/backup",
    "http://shopai.lab/admin/backup%00.css",         # null byte
])
def test_excluded_path_encoding_tricks(scope, url):
    d = ScopeGuard(scope).check(url)
    assert not d.allowed, url
    assert "excluded" in d.reason, (url, d.reason)
