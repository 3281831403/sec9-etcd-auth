"""Public contract tests for the etcd style auth authorizer."""

from __future__ import annotations

import pytest

from etcdauth import (
    advance_request,
    authorize,
    authorize_key_request,
    key_in_range,
    open_request,
    parse_auth,
    parse_request,
    parse_role,
    parse_user,
)

AUTH_DOC = {
    "enabled": True,
    "users": [
        {"name": "root", "roles": [], "no_password": True},
        {"name": "alice", "roles": ["app-writer"], "no_password": False},
        {"name": "bob", "roles": ["app-reader"], "no_password": False},
    ],
    "roles": [
        {"name": "app-writer", "permissions": [{"perm": "readwrite", "key": "app/", "range_end": ""}]},
        {"name": "app-reader", "permissions": [{"perm": "read", "key": "app/", "range_end": "app0"}]},
    ],
}


def test_key_ranges() -> None:
    assert key_in_range({"key": "a", "range_end": "c"}, "a") is True
    assert key_in_range({"key": "a", "range_end": "c"}, "b") is True
    assert key_in_range({"key": "a", "range_end": "c"}, "c") is False
    assert key_in_range({"key": "a", "range_end": ""}, "z") is True
    assert key_in_range({"key": "a", "range_end": ""}, "0") is False
    assert key_in_range({"key": "", "range_end": ""}, "anything") is True
    assert key_in_range({"key": "a", "range_end": None}, "a") is True
    assert key_in_range({"key": "a", "range_end": None}, "b") is False
    with pytest.raises(ValueError):
        key_in_range({"key": "a"}, "b")


def test_auth_document() -> None:
    auth = parse_auth(AUTH_DOC)
    assert auth["enabled"] is True
    assert auth["users"]["alice"]["roles"] == ["app-writer"]
    assert auth["roles"]["app-reader"]["permissions"][0]["range_end"] == "app0"
    assert parse_user({"name": "carol", "roles": [], "no_password": True})["roles"] == []
    with pytest.raises(ValueError):
        parse_auth(dict(AUTH_DOC, enabled=1))
    with pytest.raises(ValueError):
        parse_auth(dict(AUTH_DOC, users=[{"name": "alice", "roles": ["ghost"], "no_password": False}]))
    with pytest.raises(ValueError):
        parse_auth({"enabled": True, "users": [], "roles": []})
    with pytest.raises(ValueError):
        parse_role({"name": "x", "permissions": [{"perm": "read", "key": "a", "range_end": "a"}]})
    with pytest.raises(ValueError):
        parse_role({"name": "x", "permissions": [{"perm": "admin", "key": "a", "range_end": None}]})


def test_authorize_permissions() -> None:
    auth = parse_auth(AUTH_DOC)
    assert authorize(auth, {"user": "alice", "verb": "range", "key": "app/x"})["allowed"] is True
    assert authorize(auth, {"user": "alice", "verb": "put", "key": "app/x"})["allowed"] is True
    assert authorize(auth, {"user": "alice", "verb": "range", "key": "app"})["allowed"] is False
    assert authorize(auth, {"user": "bob", "verb": "delete", "key": "app/x"})["allowed"] is False
    assert authorize(auth, {"user": "bob", "verb": "range", "key": "app/x"})["allowed"] is True
    assert authorize(auth, {"user": "bob", "verb": "range", "key": "appz"})["allowed"] is False
    assert authorize(auth, {"user": "bob", "verb": "put", "key": "app/x"})["allowed"] is False


def test_root_and_disabled_auth() -> None:
    auth = parse_auth(AUTH_DOC)
    assert authorize(auth, {"user": "root", "verb": "delete", "key": "z"}) == {
        "allowed": True,
        "reason": "root user",
        "role": "root",
    }
    disabled = parse_auth({"enabled": False, "users": [], "roles": []})
    assert authorize(disabled, {"user": "ghost", "verb": "put", "key": "z"}) == {
        "allowed": True,
        "reason": "auth disabled",
        "role": None,
    }
    assert authorize(auth, {"user": "nobody", "verb": "range", "key": "app/x"}) == {
        "allowed": False,
        "reason": "unknown user",
        "role": None,
    }


def test_request_pipeline() -> None:
    spec = {"auth": AUTH_DOC, "request": {"user": "alice", "verb": "range", "key": "app/x"}}
    session = open_request(spec)
    assert session["stage"] == "received"
    with pytest.raises(ValueError):
        advance_request(session, "ranged")
    parsed = advance_request(session, "parsed")
    assert parsed["stage"] == "parsed"
    assert session["auth"] is None
    with pytest.raises(ValueError):
        advance_request(parsed, "parsed")
    resolved = advance_request(parsed, "user")
    assert resolved["user"]["name"] == "alice"
    ranged = advance_request(resolved, "ranged")
    decided = advance_request(ranged, "decided")
    expected = {
        "user": "alice",
        "verb": "range",
        "key": "app/x",
        "allowed": True,
        "reason": "granted",
        "role": "app-writer",
    }
    assert decided["result"] == expected
    assert authorize_key_request(spec) == expected
    with pytest.raises(ValueError):
        parse_request({"user": "alice", "verb": "range", "key": ""})
    with pytest.raises(ValueError):
        parse_request({"user": "alice", "verb": "watch", "key": "app/x"})