"""Deployment security: scrypt passwords, HMAC tokens, API keys, RBAC, SSRF guard & audit log."""

import base64
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
import hashlib
import hmac
import ipaddress
import json
import secrets
import socket
from urllib.parse import urlparse

from fastapi import Depends, HTTPException, Request, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import Settings
from app.database import get_db
from app.models import ApiKey, AuditLog, UserAccount

_EPHEMERAL_SECRET = secrets.token_urlsafe(32)


def _session_secret(settings: Settings) -> bytes:
    return (settings.session_secret or _EPHEMERAL_SECRET).encode("utf-8")


# --- Fernet symmetric encryption at rest for outbound webhook signing secrets ---
def _get_fernet(settings: Settings | None = None):
    from cryptography.fernet import Fernet

    raw = ""
    if settings is not None:
        raw = settings.encryption_key or settings.session_secret
    seed = (raw or _EPHEMERAL_SECRET).encode("utf-8")
    key = base64.urlsafe_b64encode(hashlib.sha256(seed).digest())
    return Fernet(key)


def encrypt_secret(plaintext: str, settings: Settings | None = None) -> str:
    """Encrypt a secret for DB storage using Fernet (prefixed with 'enc:')."""
    if not plaintext:
        return ""
    if plaintext.startswith("enc:"):
        return plaintext
    token = _get_fernet(settings).encrypt(plaintext.encode("utf-8")).decode("ascii")
    return f"enc:{token}"


def decrypt_secret(stored: str, settings: Settings | None = None) -> str:
    """Decrypt a Fernet-encrypted secret in memory; passes through legacy plaintext safely."""
    if not stored:
        return ""
    if not stored.startswith("enc:"):
        return stored
    token = stored[4:].encode("ascii")
    return _get_fernet(settings).decrypt(token).decode("utf-8")


# --- Password hashing (stdlib scrypt — zero extra dependencies) ---
def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    dk = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=2**14, r=8, p=1, dklen=32)
    return f"scrypt${base64.b64encode(salt).decode()}${base64.b64encode(dk).decode()}"


def verify_password(password: str, stored_hash: str) -> bool:
    try:
        scheme, salt_b64, dk_b64 = stored_hash.split("$", 2)
        if scheme != "scrypt":
            return False
        salt = base64.b64decode(salt_b64.encode())
        expected = base64.b64decode(dk_b64.encode())
        actual = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=2**14, r=8, p=1, dklen=len(expected))
        return hmac.compare_digest(actual, expected)
    except Exception:
        return False


# --- API Key generation & lookup ---
def generate_api_key(prefix: str = "po_live_") -> tuple[str, str, str]:
    """Return (raw_key, key_prefix_display, sha256_hash)."""
    token = secrets.token_urlsafe(24)
    raw = f"{prefix}{token}"
    display_prefix = f"{raw[:14]}…"
    return raw, display_prefix, hash_api_key(raw)


def hash_api_key(raw_key: str) -> str:
    return hashlib.sha256(raw_key.encode("utf-8")).hexdigest()


def lookup_api_key(db: Session, raw_key: str) -> ApiKey | None:
    if not raw_key:
        return None
    digest = hash_api_key(raw_key)
    key = db.scalar(select(ApiKey).where(ApiKey.key_hash == digest))
    if key is None or not key.is_active or key.revoked_at is not None:
        return None
    if key.expires_at is not None:
        exp = key.expires_at if key.expires_at.tzinfo else key.expires_at.replace(tzinfo=timezone.utc)
        if exp <= datetime.now(timezone.utc):
            return None
    return key


def parse_scopes(scopes_str: str) -> set[str]:
    return {s.strip().lower() for s in (scopes_str or "").split(",") if s.strip()}


def parse_allowed_services(raw_json: str) -> set[str]:
    try:
        items = json.loads(raw_json or "[]")
        return {str(x).strip() for x in items if str(x).strip()}
    except json.JSONDecodeError:
        return set()


# --- Signed HMAC session tokens ---
def create_session_token(username: str, role: str, settings: Settings) -> tuple[str, str]:
    exp_dt = datetime.now(timezone.utc) + timedelta(hours=settings.session_ttl_hours)
    payload = {"sub": username, "role": role, "exp": int(exp_dt.timestamp())}
    body = base64.urlsafe_b64encode(json.dumps(payload).encode()).decode().rstrip("=")
    sig = hmac.new(_session_secret(settings), body.encode(), hashlib.sha256).digest()
    sig_b64 = base64.urlsafe_b64encode(sig).decode().rstrip("=")
    return f"{body}.{sig_b64}", exp_dt.isoformat()


def verify_session_token(token: str, settings: Settings) -> dict | None:
    try:
        body, sig_b64 = token.split(".", 1)
        expected_sig = hmac.new(_session_secret(settings), body.encode(), hashlib.sha256).digest()
        expected_b64 = base64.urlsafe_b64encode(expected_sig).decode().rstrip("=")
        if not hmac.compare_digest(sig_b64, expected_b64):
            return None
        padded = body + "=" * (-len(body) % 4)
        payload = json.loads(base64.urlsafe_b64decode(padded).decode())
        if int(payload.get("exp", 0)) <= int(datetime.now(timezone.utc).timestamp()):
            return None
        return payload
    except Exception:
        return None


# --- SSRF-safe webhook URL validation & payload signing ---
def validate_webhook_url(
    url: str,
    *,
    require_https: bool = False,
    allow_private_ips: bool = False,
    allowed_hosts: set[str] | None = None,
) -> str:
    parsed = urlparse(url.strip())
    if parsed.scheme not in {"http", "https"}:
        raise ValueError("Webhook URL must use http or https scheme.")
    if require_https and parsed.scheme != "https":
        raise ValueError("HTTPS is required for webhook URLs in this deployment.")
    if not parsed.hostname:
        raise ValueError("Webhook URL must include a valid hostname.")

    host = parsed.hostname.lower()
    if allowed_hosts and host not in allowed_hosts:
        raise ValueError(f"Webhook host '{host}' is not in the configured allowlist.")

    if not allow_private_ips:
        if host in {"localhost", "metadata.google.internal"}:
            raise ValueError(f"Webhook host '{host}' is blocked by SSRF protection.")
        try:
            infos = socket.getaddrinfo(host, parsed.port or (443 if parsed.scheme == "https" else 80))
            for info in infos:
                ip_str = info[4][0]
                ip = ipaddress.ip_address(ip_str)
                if (
                    ip.is_private
                    or ip.is_loopback
                    or ip.is_link_local
                    or ip.is_multicast
                    or ip.is_reserved
                    or ip.is_unspecified
                ):
                    raise ValueError(
                        f"Webhook target IP {ip_str} is blocked by SSRF protection (private/internal address)."
                    )
        except socket.gaierror:
            # Allow unresolved fake domains only if it's not an obvious IP literal
            try:
                ip = ipaddress.ip_address(host)
                if ip.is_private or ip.is_loopback or ip.is_link_local:
                    raise ValueError(f"Webhook IP {host} is blocked by SSRF protection.")
            except ValueError:
                pass
    return url.strip()


def sign_webhook_payload(secret: str, raw_body: bytes, timestamp: str) -> str:
    message = f"{timestamp}.".encode() + raw_body
    digest = hmac.new(secret.encode("utf-8"), message, hashlib.sha256).hexdigest()
    return f"t={timestamp},v1={digest}"


# --- RBAC Principal & Dependencies ---
@dataclass
class Principal:
    username: str
    role: str  # admin | viewer | service
    auth_method: str  # demo | session | api_key
    scopes: set[str] = field(default_factory=set)
    api_key_id: int | None = None
    app_name: str = ""
    allowed_services: set[str] = field(default_factory=set)

    def can_access(self, min_role: str) -> bool:
        rank = {"service": 0, "viewer": 1, "admin": 2}
        return rank.get(self.role, 0) >= rank.get(min_role, 99)


def _extract_bearer(request: Request) -> str:
    auth = request.headers.get("Authorization", "")
    if auth.lower().startswith("bearer "):
        return auth[7:].strip()
    cookie_token = request.cookies.get("pulseops_session", "")
    return cookie_token.strip()


def get_optional_principal(request: Request, db: Session = Depends(get_db)) -> Principal | None:
    settings: Settings = request.app.state.settings

    # 1. Check session token (Authorization: Bearer or HttpOnly cookie)
    token = _extract_bearer(request)
    if token:
        payload = verify_session_token(token, settings)
        if payload:
            role = str(payload.get("role", "viewer"))
            return Principal(
                username=str(payload.get("sub", "user")),
                role=role,
                auth_method="session",
                scopes={"read", "admin"} if role == "admin" else {"read"},
            )

    # 2. Check X-API-Key header against DB-managed keys
    raw_key = request.headers.get("X-API-Key", "").strip()
    if raw_key:
        if settings.ingest_api_key and hmac.compare_digest(raw_key, settings.ingest_api_key):
            return Principal(
                username="legacy-static-key",
                role="service",
                auth_method="api_key",
                scopes={"ingest"},
            )
        ak = lookup_api_key(db, raw_key)
        if ak is not None:
            scopes = parse_scopes(ak.scopes)
            role = "admin" if "admin" in scopes else ("viewer" if "read" in scopes else "service")
            return Principal(
                username=f"key:{ak.name}",
                role=role,
                auth_method="api_key",
                scopes=scopes,
                api_key_id=ak.id,
                app_name=ak.app_name,
                allowed_services=parse_allowed_services(ak.allowed_services_json),
            )
    return None


def require_access(min_role: str = "viewer"):
    """Enforce RBAC when AUTH_ENABLED=true; open demo admin mode when AUTH_ENABLED=false."""

    def _dependency(request: Request, db: Session = Depends(get_db)) -> Principal:
        settings: Settings = request.app.state.settings
        principal = get_optional_principal(request, db)
        if principal is not None:
            if not principal.can_access(min_role):
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail=f"Insufficient permissions (requires role '{min_role}').",
                )
            return principal

        if not settings.auth_enabled:
            return Principal(
                username="demo-admin",
                role="admin",
                auth_method="demo",
                scopes={"ingest", "read", "admin"},
            )

        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required. Sign in at /api/v1/auth/login or supply an authorized X-API-Key.",
        )

    return _dependency


def seed_default_admin(db: Session, settings: Settings) -> None:
    """Create the initial admin account from env when auth is enabled and no users exist."""
    if not settings.admin_password:
        return
    existing = db.scalar(select(UserAccount).where(UserAccount.username == settings.admin_username))
    if existing is None:
        db.add(
            UserAccount(
                username=settings.admin_username,
                password_hash=hash_password(settings.admin_password),
                role="admin",
                is_active=True,
            )
        )
        db.flush()


def record_audit_event(
    db: Session,
    *,
    actor: str,
    action: str,
    resource: str = "",
    detail: str = "",
    ip_address: str = "",
) -> None:
    db.add(
        AuditLog(
            actor=actor[:80],
            action=action[:80],
            resource=resource[:120],
            detail=detail[:1000],
            ip_address=ip_address[:64],
            created_at=datetime.now(timezone.utc),
        )
    )
