"""Public acceptance tests for pushed authorization requests."""

from __future__ import annotations

import pytest

from parreq import (
    STAGES,
    authenticate,
    check_params,
    compile_client,
    mint,
    profile,
    record_request,
    redeem,
    respond,
    run_par,
)

JTI = "jti-abcdefgh"
URI_STATE = "state-abcdefgh"


def doc(**over):
    raw = {
        "client_id": "client-a",
        "auth_method": "private_key_jwt",
        "redirect_uris": ["https://app.example/cb"],
        "scopes": ["read:orders", "write:orders"],
        "ttl": 120,
        "require_pkce": False,
    }
    raw.update(over)
    return {"client": raw}


def assertion(**over):
    raw = {"iss": "client-a", "sub": "client-a", "aud": "https://as.example/par", "exp": 1290, "jti": JTI}
    raw.update(over)
    return raw


def params(**over):
    raw = {
        "response_type": "code",
        "client_id": "client-a",
        "redirect_uri": "https://app.example/cb",
        "scope": ["read:orders"],
        "state": URI_STATE,
    }
    raw.update(over)
    return raw


def parsed(**over):
    return compile_client(doc(**over))


def authed(now=1000, history=None, **over):
    return authenticate(parsed(), assertion(**over), history or [], now)


def checked(params_over=None, **over):
    return check_params(authed(), params(**(params_over or {})))


def test_assertion_window_edges():
    assert authed()["state"] == "authed"
    assert authed(exp=1300)["state"] == "authed"
    assert authed(exp=1301)["reason"] == "expired"
    assert authed(exp=999)["reason"] == "expired"


def test_assertion_identifier_replay_scan():
    head = authed(history=[JTI, "otherjti12"])
    assert head["state"] == "skipped" and head["reason"] == "replay"
    tail = authed(history=["otherjti12", JTI])
    assert tail["state"] == "skipped" and tail["reason"] == "replay"


def test_redirect_uri_matches_exactly():
    state = checked({"redirect_uri": "https://app.example/CB"})
    assert state["state"] == "skipped" and state["reason"] == "redirect"
    assert checked()["state"] == "checked"


def test_pkce_challenge_length_window():
    wide = checked({"code_challenge": "a" * 43, "code_challenge_method": "S256"})
    assert wide["state"] == "checked"
    with pytest.raises(ValueError):
        checked({"code_challenge": "a" * 42, "code_challenge_method": "S256"})


def test_push_response_shape():
    ledger = {}
    response = run_par(doc(), assertion(), params(), [], ledger, 1000)
    assert response["state"] == "pushed"
    assert response["stages"] == list(STAGES[:5])
    assert response["expires_in"] == 120
    assert set(response) == {"state", "stage", "stages", "request_uri", "expires_in"}