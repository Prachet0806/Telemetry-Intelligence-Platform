"""OIDC: JWT-scoped API access and claim-based dashboard roles."""

import json
import threading
import time
import types
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi.testclient import TestClient

import api.main as api

ISSUER, AUD = "https://idp.example", "tip-api"
_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)


def _token(scope="tip:read", key=_KEY, alg="RS256", **over):
    claims = {
        "iss": ISSUER,
        "aud": AUD,
        "sub": "svc-reporting",
        "exp": int(time.time()) + 300,
        "scope": scope,
    }
    claims.update(over)
    claims = {k: v for k, v in claims.items() if v is not None}
    return jwt.encode(claims, key, algorithm=alg, headers={"kid": "k1"})


@pytest.fixture
def client(monkeypatch):
    monkeypatch.setenv("OIDC_ISSUER", ISSUER)
    monkeypatch.setenv("OIDC_AUDIENCE", AUD)
    monkeypatch.setenv("API_KEY", "legacy-key")  # must not be accepted once OIDC is on
    fake = types.SimpleNamespace(
        get_signing_key_from_jwt=lambda t: types.SimpleNamespace(key=_KEY.public_key())
    )
    monkeypatch.setattr(api, "_jwks_client", lambda issuer: fake)
    monkeypatch.setattr(
        "reporting.history_store.list_runs", lambda limit=20: [{"run_id": "r1"}]
    )
    return TestClient(api.app)


def _get(client, path, token):
    return client.get(
        path, headers={"Authorization": f"Bearer {token}"} if token else {}
    )


def test_valid_token_with_scope(client):
    assert _get(client, "/runs", _token()).status_code == 200


@pytest.mark.parametrize(
    "token, code",
    [
        (None, 401),
        ("legacy-key", 401),  # shared key no longer works
        (lambda: _token(aud="someone-else"), 401),
        (lambda: _token(iss="https://evil.example"), 401),
        (lambda: _token(exp=int(time.time()) - 10), 401),
        (lambda: _token(sub=None), 401),  # sub is required
        (lambda: _token(scope="tip:export"), 403),  # wrong scope for /runs
        (
            lambda: _token(
                key=rsa.generate_private_key(public_exponent=65537, key_size=2048)
            ),
            401,
        ),
    ],
)
def test_rejected_tokens(client, token, code):
    assert (
        _get(client, "/runs", token() if callable(token) else token).status_code == code
    )


def test_hs256_signed_with_public_key_is_rejected(client):
    """Algorithm confusion: an HMAC token keyed with the public key must not verify."""
    from cryptography.hazmat.primitives import serialization

    pem = _KEY.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    # PyJWT refuses to HMAC-sign with a PEM key, so build the forged token by hand.
    import base64
    import hashlib
    import hmac as _hmac

    def b64(b):
        return base64.urlsafe_b64encode(b).rstrip(b"=").decode()

    head = b64(json.dumps({"alg": "HS256", "typ": "JWT", "kid": "k1"}).encode())
    body = b64(
        json.dumps(
            {
                "iss": ISSUER,
                "aud": AUD,
                "sub": "x",
                "exp": int(time.time()) + 300,
                "scope": "tip:read",
            }
        ).encode()
    )
    sig = b64(_hmac.new(pem, f"{head}.{body}".encode(), hashlib.sha256).digest())
    forged = f"{head}.{body}.{sig}"
    assert _get(client, "/runs", forged).status_code == 401


def test_export_needs_export_scope(client, monkeypatch):
    monkeypatch.setattr(api, "_latest_brief", lambda: {"Severity": "Low"})
    assert _get(client, "/export/csv", _token("tip:read")).status_code == 403
    assert _get(client, "/export/csv", _token("tip:read tip:export")).status_code == 200
    assert (
        _get(client, "/export/csv", _token(scope=None, scp=["tip:export"])).status_code
        == 200
    )


def test_missing_audience_fails_closed(client, monkeypatch):
    monkeypatch.delenv("OIDC_AUDIENCE")
    assert _get(client, "/runs", _token()).status_code == 503


def test_real_discovery_and_jwks_fetch(monkeypatch):
    """End to end against a local identity provider: discovery document, then JWKS."""
    jwk = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(_KEY.public_key()))
    jwk.update(kid="k1", use="sig", alg="RS256")

    class IdP(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_GET(self):
            base = f"http://127.0.0.1:{self.server.server_address[1]}"
            doc = (
                {"issuer": base, "jwks_uri": base + "/jwks"}
                if self.path.endswith("openid-configuration")
                else {"keys": [jwk]}
            )
            body = json.dumps(doc).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    idp = ThreadingHTTPServer(("127.0.0.1", 0), IdP)
    threading.Thread(target=idp.serve_forever, daemon=True).start()
    issuer = f"http://127.0.0.1:{idp.server_address[1]}"
    try:
        api._jwks_client.cache_clear()
        monkeypatch.setenv("OIDC_ISSUER", issuer)
        monkeypatch.setenv("OIDC_AUDIENCE", AUD)
        monkeypatch.setattr("reporting.history_store.list_runs", lambda limit=20: [])
        c = TestClient(api.app)
        good = jwt.encode(
            {
                "iss": issuer,
                "aud": AUD,
                "sub": "s",
                "exp": int(time.time()) + 60,
                "scope": "tip:read",
            },
            _KEY,
            algorithm="RS256",
            headers={"kid": "k1"},
        )
        assert _get(c, "/runs", good).status_code == 200
    finally:
        api._jwks_client.cache_clear()
        idp.shutdown()


def test_without_oidc_the_legacy_key_still_works(monkeypatch):
    monkeypatch.delenv("OIDC_ISSUER", raising=False)
    monkeypatch.setenv("API_KEY", "k")
    monkeypatch.setattr("reporting.history_store.list_runs", lambda limit=20: [])
    c = TestClient(api.app)
    assert (
        _get(c, "/runs", "k").status_code == 200
        and _get(c, "/runs", "x").status_code == 401
    )


# -- dashboard ------------------------------------------------------------------------


def test_role_from_claims_first_match_wins_and_unmapped_gets_nothing():
    from dashboard.auth import role_from_claims

    assert (
        role_from_claims({"groups": ["tip-analysts", "tip-admins"]}) == "admin"
    )  # mapping order, not claim order
    assert role_from_claims({"groups": "tip-operators other"}) == "operator"
    assert role_from_claims({"groups": ["finance"]}) is None
    assert role_from_claims({}) is None


class _FakeSt:
    """Just enough of streamlit for _render_sso."""

    def __init__(self, logged_in, claims=None):
        info = {"is_logged_in": logged_in, **(claims or {})}
        self.user = types.SimpleNamespace(get=info.get, to_dict=lambda: dict(info))
        self.session_state = {"role": "stale-admin"} if not logged_in else {}
        self.sidebar, self.shown = self, []
        self.login, self.logout = object(), object()

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def markdown(self, *a):
        pass

    def divider(self):
        pass

    def button(self, label, on_click=None):
        self.shown.append(("button", label, on_click))

    def success(self, msg):
        self.shown.append(("success", msg))

    def error(self, msg):
        self.shown.append(("error", msg))


def test_sso_session_sets_role_from_claims():
    from dashboard.auth import _render_sso

    st = _FakeSt(True, {"email": "ana@example.com", "groups": ["tip-analysts"]})
    _render_sso(st)
    assert st.session_state == {"username": "ana@example.com", "role": "analyst"}
    assert ("button", "Log out", st.logout) in st.shown


def test_sso_without_mapped_group_grants_nothing_and_logged_out_clears_role():
    from dashboard.auth import _render_sso

    st = _FakeSt(True, {"email": "x@example.com", "groups": ["finance"]})
    _render_sso(st)
    assert "role" not in st.session_state and st.shown[0][0] == "error"
    out = _FakeSt(False)
    _render_sso(out)
    assert "role" not in out.session_state and out.shown == [
        ("button", "Log in with SSO", out.login)
    ]


def test_home_page_offers_sso_only_when_auth_is_configured(monkeypatch):
    from streamlit.testing.v1 import AppTest

    from pathlib import Path

    # Absolute: Streamlit 1.67 resolves relative paths against the calling file.
    at = AppTest.from_file(
        str(Path(__file__).resolve().parents[1] / "dashboard" / "app.py"),
        default_timeout=60,
    )
    at.secrets["auth"] = {
        "redirect_uri": "http://localhost:8501/oauth2callback",
        "cookie_secret": "x" * 32,
        "client_id": "tip",
        "client_secret": "s",
        "server_metadata_url": "https://idp.example/.well-known/openid-configuration",
    }
    at.run()
    assert not at.exception
    assert [b.label for b in at.button] == ["Log in with SSO"]
    assert not [t for t in at.text_input if t.label in ("Username", "Password")]


def test_plain_http_issuer_is_refused_outside_development(monkeypatch):
    api._jwks_client.cache_clear()
    monkeypatch.setenv("APP_ENV", "production")
    with pytest.raises(RuntimeError, match="https"):
        api._jwks_client("http://idp.example")
    api._jwks_client.cache_clear()
