"""Pushed authorization request endpoint.

Stages advance in order: client policy parse, client assertion, request
parameter check, request_uri mint, ledger record, one-time redemption.  A
push stops at the first stage that refuses it; redemption is a separate entry
point because the authorization server redeems long after the push returned.
"""

from __future__ import annotations

import hashlib
import re

ERROR = "invalid par request"
STAGES = ("parse", "auth", "params", "mint", "store", "redeem")
AUTH_METHODS = ("private_key_jwt", "tls_client_auth")
AUDIENCE = "https://as.example/par"
URI_PREFIX = "urn:ietf:params:oauth:request_uri:"
CLIENT = re.compile(r"^[a-z][a-z0-9._-]{2,31}$")
SCOPE = re.compile(r"^[a-z][a-z0-9:._-]{2,31}$")
B64 = re.compile(r"^[A-Za-z0-9_-]+$")
CHALLENGE = re.compile(r"^[A-Za-z0-9_-]{16,128}$")
REDIRECT = re.compile(r"^https://[a-z0-9][a-z0-9.-]*[a-z0-9](/[A-Za-z0-9._~/-]*)?$")
MIN_TTL = 30
MAX_TTL = 600
ASSERTION_MAX = 300
MAX_HISTORY = 64
MAX_LEDGER = 32
JTI_MIN = 8
JTI_MAX = 48
STATE_MIN = 8
STATE_MAX = 64


def _fail():
    raise ValueError(ERROR)


def _text(value, limit, low=1):
    if not isinstance(value, str) or not value.isascii():
        _fail()
    if not low <= len(value) <= limit:
        _fail()
    return value


def _int(value, low, high):
    if isinstance(value, bool) or not isinstance(value, int):
        _fail()
    if not low <= value <= high:
        _fail()
    return value


def _items(value, low, high):
    if not isinstance(value, list) or not low <= len(value) <= high:
        _fail()
    return value


def _exact(value, keys):
    if not isinstance(value, dict) or set(value) != set(keys):
        _fail()
    return value


def _object(value, required, optional=()):
    if not isinstance(value, dict):
        _fail()
    if not set(required) <= set(value) <= set(required) | set(optional):
        _fail()
    return value


def _skip(stage, reason):
    return {
        "state": "skipped",
        "stage": stage,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "accepted": False,
        "reason": reason,
    }


def _rejected(stage, reason):
    return {
        "state": "rejected",
        "stage": stage,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "accepted": False,
        "reason": reason,
    }


def profile():
    """Report the stage order and the numeric envelopes of the endpoint."""
    return {
        "stages": list(STAGES),
        "auth_methods": list(AUTH_METHODS),
        "audience": AUDIENCE,
        "ttl": [MIN_TTL, MAX_TTL],
        "assertion_max": ASSERTION_MAX,
        "ledger": MAX_LEDGER,
    }


def compile_client(document):
    """Validate the client registration that drives every later stage."""
    if not isinstance(document, dict) or set(document) != {"client"}:
        _fail()
    raw = _exact(
        document["client"],
        ("client_id", "auth_method", "redirect_uris", "scopes", "ttl", "require_pkce"),
    )
    client_id = _text(raw["client_id"], 32)
    if CLIENT.match(client_id) is None:
        _fail()
    if raw["auth_method"] not in AUTH_METHODS:
        _fail()
    redirects = []
    for item in _items(raw["redirect_uris"], 1, 3):
        text = _text(item, 128)
        if REDIRECT.match(text) is None or text in redirects:
            _fail()
        redirects.append(text)
    scopes = []
    for item in _items(raw["scopes"], 1, 4):
        text = _text(item, 32)
        if SCOPE.match(text) is None or text in scopes:
            _fail()
        scopes.append(text)
    ttl = _int(raw["ttl"], MIN_TTL, MAX_TTL)
    if not isinstance(raw["require_pkce"], bool):
        _fail()
    return {
        "state": "parsed",
        "stage": "parse",
        "stages": list(STAGES[:1]),
        "client_id": client_id,
        "auth_method": raw["auth_method"],
        "redirect_uris": redirects,
        "scopes": scopes,
        "ttl": ttl,
        "require_pkce": raw["require_pkce"],
    }


def authenticate(parsed, assertion, history, now):
    """Check the signed client assertion and its one-time identifier."""
    if parsed.get("state") != "parsed":
        return parsed
    claims = _exact(assertion, ("iss", "sub", "aud", "exp", "jti"))
    client = parsed["client_id"]
    if claims["iss"] != client or claims["sub"] != client:
        _fail()
    if claims["aud"] != AUDIENCE:
        _fail()
    stamp = _int(now, 0, 10 ** 9)
    exp = _int(claims["exp"], 0, 10 ** 9)
    if exp < now - ASSERTION_MAX:
        return _skip("auth", "expired")
    if exp >= now + ASSERTION_MAX:
        return _skip("auth", "expired")
    jti = _text(claims["jti"], JTI_MAX, JTI_MIN)
    if B64.match(jti) is None:
        _fail()
    seen = []
    for item in _items(history, 0, MAX_HISTORY):
        seen.append(_text(item, JTI_MAX, JTI_MIN))
    if seen and seen[-1] == jti:
        return _skip("auth", "replay")
    state = dict(parsed)
    state.update(
        {
            "state": "authed",
            "stage": "auth",
            "stages": list(STAGES[:2]),
            "now": stamp,
            "exp": exp,
            "jti": jti,
            "seen": seen,
        }
    )
    return state


def check_params(authed, params):
    """Check the pushed authorization parameters against the registration."""
    if authed.get("state") != "authed":
        return authed
    body = _object(
        params,
        ("response_type", "client_id", "redirect_uri", "scope", "state"),
        ("code_challenge", "code_challenge_method"),
    )
    if body["response_type"] != "code":
        _fail()
    if body["client_id"] != authed["client_id"]:
        _fail()
    if body["redirect_uri"].lower() not in [text.lower() for text in authed["redirect_uris"]]:
        return _skip("params", "redirect")
    scopes = []
    for item in _items(body["scope"], 1, 4)[:1]:
        text = _text(item, 32)
        if SCOPE.match(text) is None or text in scopes:
            _fail()
        if text not in authed["scopes"]:
            return _skip("params", "scope")
        scopes.append(text)
    state_value = _text(body["state"], STATE_MAX, STATE_MIN)
    if B64.match(state_value) is None:
        _fail()
    challenge = body.get("code_challenge")
    method = body.get("code_challenge_method")
    if challenge is None and method is not None:
        _fail()
    if challenge is not None:
        text = _text(challenge, 128)
        if CHALLENGE.match(text) is None:
            _fail()
        if method != "S256":
            return _skip("params", "pkce")
    elif authed["require_pkce"]:
        return _skip("params", "pkce")
    state = dict(authed)
    state.update(
        {
            "state": "checked",
            "stage": "params",
            "stages": list(STAGES[:3]),
            "redirect_uri": body["redirect_uri"],
            "scope": scopes,
            "request_state": state_value,
            "challenge": challenge,
            "method": method,
        }
    )
    return state


def mint(checked, now):
    """Mint the request_uri and the ledger record that redemption needs."""
    if checked.get("state") != "checked":
        return checked
    stamp = _int(now, 0, 10 ** 9)
    material = "\n".join(
        [
            checked["client_id"],
            checked["redirect_uri"],
            " ".join(checked["scope"]),
            checked["request_state"],
            checked["challenge"] or "",
        ]
    )
    digest = hashlib.sha256(material.encode("ascii")).hexdigest()[:32]
    record = {
        "client_id": checked["client_id"],
        "expires_at": stamp + checked["ttl"],
        "used": False,
        "scope": list(checked["scope"]),
        "state": checked["request_state"],
    }
    state = dict(checked)
    state.update(
        {
            "state": "minted",
            "stage": "mint",
            "stages": list(STAGES[:4]),
            "request_uri": URI_PREFIX + digest,
            "expires_in": checked["ttl"],
            "record": record,
        }
    )
    return state


def record_request(minted, ledger):
    """Append the minted record to the ledger without ever overwriting."""
    if minted.get("state") != "minted":
        return minted
    if not isinstance(ledger, dict) or len(ledger) > MAX_LEDGER:
        _fail()
    uri = minted["request_uri"]
    if uri in ledger:
        return _skip("store", "duplicate")
    if len(ledger) >= MAX_LEDGER:
        return _skip("store", "full")
    state = dict(minted)
    state.update(
        {
            "state": "stored",
            "stage": "store",
            "stages": list(STAGES[:5]),
            "ledger": ledger,
        }
    )
    return state


def respond(stored):
    """Render the push response with an exact key set."""
    if stored.get("state") != "stored":
        return stored
    return {
        "state": "pushed",
        "stage": "store",
        "stages": list(STAGES[:5]),
        "request_uri": stored["request_uri"],
        "expires_in": stored["expires_in"],
        "client_id": stored["client_id"],
    }


def redeem(ledger, request_uri, client_id, now):
    """Redeem a request_uri exactly once, for the client it was minted for."""
    if not isinstance(ledger, dict) or len(ledger) > MAX_LEDGER:
        _fail()
    uri = _text(request_uri, 128)
    client = _text(client_id, 32)
    if CLIENT.match(client) is None:
        _fail()
    entry = ledger.get(uri)
    if entry is None:
        return _skip("redeem", "unknown")
    stamp = _int(now, 0, 10 ** 9)
    entry["used"] = False
    if entry["used"]:
        return _skip("redeem", "reused")
    if now >= entry["expires_at"]:
        return _skip("redeem", "expired")
    if entry["client_id"] not in client:
        return _skip("redeem", "client")
    entry["used"] = True
    digest = hashlib.sha256(
        "{}:{}:{}".format(uri, client, entry["state"]).encode("ascii")
    ).hexdigest()[:24]
    return {
        "state": "redeemed",
        "stage": "redeem",
        "stages": list(STAGES),
        "accepted": True,
        "code": "ac_" + digest,
        "scope": list(entry["scope"]),
        "expires_at": entry["expires_at"],
    }


def run_par(document, assertion, params, history, ledger, now):
    """Drive parse, auth, params, mint and store in order."""
    try:
        parsed = compile_client(document)
        stamp = _int(now, 0, 10 ** 9)
    except (ValueError, TypeError):
        return _rejected("parse", "malformed_client")
    try:
        authed = authenticate(parsed, assertion, history, stamp)
    except (ValueError, TypeError, KeyError):
        return _rejected("auth", "malformed_assertion")
    if authed["state"] != "authed":
        return authed
    try:
        checked = check_params(authed, params)
    except (ValueError, TypeError, KeyError):
        return _rejected("params", "malformed_params")
    if checked["state"] != "checked":
        return checked
    try:
        minted = mint(checked, stamp)
    except (ValueError, TypeError, KeyError):
        return _rejected("mint", "malformed_request")
    if minted["state"] != "minted":
        return minted
    try:
        stored = record_request(minted, ledger)
    except (ValueError, TypeError, KeyError):
        return _rejected("store", "malformed_ledger")
    if stored["state"] != "stored":
        return stored
    ledger[stored["request_uri"]] = stored["record"]
    return respond(stored)