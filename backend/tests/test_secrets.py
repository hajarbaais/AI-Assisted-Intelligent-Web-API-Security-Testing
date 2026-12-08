from warden.core.secrets import MASK, is_sensitive_name, mask_text, mask_url, mask_value

JWT = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.abcDEF123_-x"


def test_sensitive_names():
    for n in ("password", "new_password", "X-API-Key", "access_token", "Authorization", "JSESSIONID",
              "csrf_token", "pin", "otp"):
        assert is_sensitive_name(n), n
    for n in ("email", "author", "shipping", "spinner", "q", "productId", "description"):
        assert not is_sensitive_name(n), n


def test_mask_value():
    assert mask_value("password", "hunter2") == MASK
    assert mask_value("q", "apple") == "apple"
    assert mask_value("comment", f"hello {JWT}") == f"hello {MASK}"
    assert mask_value("x", None) is None


def test_mask_text_shapes():
    assert MASK in mask_text("Authorization: Bearer abcdefghijklmnop")
    assert mask_text("key AKIAABCDEFGHIJKLMNOP end") == f"key {MASK} end"
    assert mask_text("nothing here") == "nothing here"


def test_mask_url():
    u = mask_url(f"http://alice:pw@shop.lab/rest/user/whoami?token={JWT}&q=apple")
    assert "alice" not in u and "pw@" not in u and JWT not in u
    assert "q=apple" in u and "shop.lab/rest/user/whoami" in u
    assert mask_url(f"http://shop.lab/reset/{JWT}") == f"http://shop.lab/reset/{MASK}"
    assert mask_url("http://shop.lab/a?b=c") == "http://shop.lab/a?b=c"
