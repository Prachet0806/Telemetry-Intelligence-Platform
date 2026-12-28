# api/main.py
"""FastAPI service (#16): briefs, runs, health, export."""

from __future__ import annotations

import hmac
import json
import logging
import os
from functools import lru_cache
from pathlib import Path

from common.env import is_development
from fastapi import Depends, FastAPI, HTTPException, Query, Response
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

PROJECT_ROOT = Path(__file__).resolve().parents[1]

app = FastAPI(title="Decision Intelligence API", version="1.0.0")

_bearer = HTTPBearer(auto_error=False)
logger = logging.getLogger("tip.api.access")

# Asymmetric only: accepting HS256 would let anyone holding the public key forge tokens.
_ALGORITHMS = ["RS256", "RS384", "RS512", "ES256", "ES384", "PS256"]


@lru_cache(maxsize=4)
def _jwks_client(issuer: str):
    """Signing keys published by the issuer (OIDC discovery, then its jwks_uri)."""
    import urllib.request
    from urllib.parse import urlsplit

    import jwt

    allowed = {"https", "http"} if is_development() else {"https"}

    def valid_url(value):
        if not isinstance(value, str) or any(ord(c) <= 32 for c in value):
            return False
        try:
            url = urlsplit(value)
            return (
                url.scheme in allowed
                and bool(url.hostname)
                and url.username is None
                and not url.fragment
                and url.port != 0
            )
        except ValueError:
            return False

    if not valid_url(issuer) or urlsplit(issuer).query:
        raise RuntimeError("OIDC_ISSUER must be an https:// URL outside development")
    url = issuer.rstrip("/") + "/.well-known/openid-configuration"

    class NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, *args, **kwargs):
            return None

    with urllib.request.build_opener(NoRedirect).open(url, timeout=10) as response:
        try:
            meta = json.load(response)
        except (ValueError, UnicodeError) as exc:
            raise RuntimeError("OIDC discovery document is malformed") from exc
    if not isinstance(meta, dict) or not isinstance(meta.get("issuer"), str):
        raise RuntimeError("OIDC discovery document is malformed")
    if meta["issuer"].rstrip("/") != issuer.rstrip("/"):
        raise RuntimeError("OIDC discovery document is for a different issuer")
    jwks_uri = meta.get("jwks_uri")
    if not valid_url(jwks_uri):
        raise RuntimeError("OIDC discovery document has an invalid JWKS URL")
    return jwt.PyJWKClient(jwks_uri, timeout=10)


def _verify_jwt(token: str, scope: str) -> dict:
    """Claims of a valid token carrying ``scope``. Raises HTTPException 401 / 403 / 503."""
    import jwt

    issuer, audience = (
        os.getenv("OIDC_ISSUER", "").strip(),
        os.getenv("OIDC_AUDIENCE", "").strip(),
    )
    if not audience:
        raise HTTPException(503, "OIDC_AUDIENCE must be set when OIDC_ISSUER is set")
    try:
        key = _jwks_client(issuer).get_signing_key_from_jwt(token).key
        claims = jwt.decode(
            token,
            key,
            algorithms=_ALGORITHMS,
            audience=audience,
            issuer=issuer,
            options={"require": ["exp", "iss", "aud", "sub"]},
        )
    except jwt.PyJWTError as exc:
        raise HTTPException(401, f"Invalid token: {type(exc).__name__}") from exc
    except (OSError, RuntimeError, KeyError) as exc:
        raise HTTPException(503, "Identity provider unavailable") from exc
    granted = claims.get("scp") or str(claims.get("scope", "")).split()
    if scope not in (granted if isinstance(granted, list) else str(granted).split()):
        raise HTTPException(403, f"Token lacks scope {scope}")
    return claims


def require_scope(scope: str):
    """Data-route guard. With OIDC_ISSUER set, a JWT from that issuer carrying ``scope``;
    otherwise the legacy shared API_KEY (fail closed unless APP_ENV=development)."""

    def dependency(
        creds: HTTPAuthorizationCredentials | None = Depends(_bearer),
    ) -> None:
        token = (creds.credentials if creds else "").strip()
        if os.getenv("OIDC_ISSUER", "").strip():
            if not token:
                raise HTTPException(401, "Missing bearer token")
            claims = _verify_jwt(token, scope)
            logger.info("access sub=%s scope=%s", claims.get("sub"), scope)
            return
        _require_api_key(token)

    return dependency


def _require_api_key(token: str) -> None:
    """Legacy shared key: open access only with APP_ENV=development."""
    expected = os.getenv("API_KEY", "").strip()
    if not expected:
        # Fail closed: an unset or unknown APP_ENV is treated as production.
        if not is_development():
            raise HTTPException(503, "API is not configured with an API key")
        return
    if not hmac.compare_digest(token.encode(), expected.encode()):
        raise HTTPException(401, "Invalid or missing API key")


def _latest_brief() -> dict:
    from reporting.run_store import latest_artifact_path

    mp = latest_artifact_path("metrics.json", PROJECT_ROOT / "data" / "processed")
    if not mp.exists():
        raise HTTPException(404, "No pipeline run yet")
    data = json.loads(mp.read_text(encoding="utf-8"))
    return data.get("decision_intelligence", {})


@app.get("/health")
def health(response: Response):
    from reporting.history_store import storage_status
    from reporting.run_store import latest_artifact_path

    try:
        latest = latest_artifact_path(
            "metrics.json", PROJECT_ROOT / "data" / "processed"
        )
        has_snapshot = latest.is_file()
    except Exception:
        has_snapshot = False
    try:
        history = storage_status()
    except Exception:
        history = "unavailable"
    ready = has_snapshot and history == "ok"
    if not ready:
        response.status_code = 503
    return {
        "status": "ok" if ready else "degraded",
        "checks": {"latest_snapshot": has_snapshot, "history_store": history},
    }


@app.get("/brief/latest", dependencies=[Depends(require_scope("tip:read"))])
def brief_latest():
    return _latest_brief()


@app.get("/brief/{run_id}", dependencies=[Depends(require_scope("tip:read"))])
def brief_by_id(run_id: str):
    from reporting.history_store import get_brief

    b = get_brief(run_id)
    if not b:
        raise HTTPException(404, f"run {run_id} not found")
    return b


@app.get("/runs", dependencies=[Depends(require_scope("tip:read"))])
def runs(limit: int = Query(default=20, ge=1, le=200)):
    from reporting.history_store import list_runs

    return list_runs(limit=limit)


@app.get("/export/csv", dependencies=[Depends(require_scope("tip:export"))])
def export_csv():
    from reporting.export_utils import brief_to_csv

    return Response(
        brief_to_csv(_latest_brief()),
        media_type="text/csv",
        headers={"Content-Disposition": "attachment; filename=brief.csv"},
    )


@app.get("/export/pdf", dependencies=[Depends(require_scope("tip:export"))])
def export_pdf():
    from reporting.export_utils import brief_to_pdf_bytes

    try:
        content = brief_to_pdf_bytes(_latest_brief())
    except RuntimeError as exc:
        raise HTTPException(503, str(exc)) from exc
    return Response(
        content,
        media_type="application/pdf",
        headers={"Content-Disposition": "attachment; filename=brief.pdf"},
    )
