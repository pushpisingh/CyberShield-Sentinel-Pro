"""Offline administrator auth: 5 roles, persistent SQLite storage, RFC 6238 TOTP with replay guard, lockout & recovery."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import struct
import time
from dataclasses import dataclass, field
from typing import Any, Optional

from cybershield.core.time_utils import utc_now_iso
from cybershield.security.authentication import hash_password, verify_password
from cybershield.security.key_manager import _dpapi_available, _dpapi_protect, _dpapi_unprotect

EXTENDED_ROLES: dict[str, set[str]] = {
    "System Administrator": {"*"},
    "Security Administrator": {
        "view_dashboard", "view_inventory", "approve_baselines", "approve_devices",
        "edit_policies", "sign_policies", "manage_backups", "manage_endpoints",
        "dual_approve", "view_audit", "manage_investigations", "export_reports",
        "manage_certificates", "manage_updates", "manage_assets", "manage_maintenance",
        "view_sensitive_ids",
    },
    "Security Analyst": {
        "view_dashboard", "view_inventory", "acknowledge_alerts", "manage_investigations",
        "record_inspections", "import_configs", "import_firmware_refs", "export_reports",
        "view_sensitive_ids",
    },
    "Read-Only Auditor": {"view_dashboard", "view_inventory", "view_audit", "view_reports"},
    "Maintenance Operator": {"view_dashboard", "view_inventory", "record_inspections", "request_change", "manage_maintenance"},
}


def generate_totp_secret() -> str:
    return base64.b32encode(secrets.token_bytes(20)).decode("ascii").rstrip("=")


def _totp_counter(timestamp: Optional[float] = None, step_sec: int = 30) -> int:
    return int((timestamp if timestamp is not None else time.time()) // step_sec)


def compute_totp(secret_b32: str, *, timestamp: Optional[float] = None, step_sec: int = 30, digits: int = 6) -> str:
    """Standard RFC 6238 TOTP using HMAC-SHA1 (offline, zero internet)."""
    padded = secret_b32.strip().upper().replace(" ", "")
    padded += "=" * ((8 - len(padded) % 8) % 8)
    key = base64.b32decode(padded, casefold=True)
    counter = _totp_counter(timestamp, step_sec)
    msg = struct.pack(">Q", counter)
    digest = hmac.new(key, msg, hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code_int = (struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF) % (10 ** digits)
    return str(code_int).zfill(digits)


def verify_totp(secret_b32: str, code: str, *, timestamp: Optional[float] = None, window: int = 1) -> bool:
    return match_totp_counter(secret_b32, code, timestamp=timestamp, window=window) is not None


def match_totp_counter(secret_b32: str, code: str, *, timestamp: Optional[float] = None, window: int = 1) -> Optional[int]:
    """Return matched 30s counter for replay prevention, or None if invalid."""
    ts = timestamp if timestamp is not None else time.time()
    clean = code.strip()
    if not clean.isdigit():
        return None
    for delta in range(-window, window + 1):
        cand_ts = ts + (delta * 30)
        expected = compute_totp(secret_b32, timestamp=cand_ts)
        if hmac.compare_digest(expected, clean):
            return _totp_counter(cand_ts)
    return None


def _token_hash(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


@dataclass
class AdminAccount:
    username: str
    role: str
    password_hash: str
    totp_secret: Optional[str] = None
    recovery_hashes: list[str] = field(default_factory=list)
    failed_attempts: int = 0
    locked_until: float = 0.0

    def has_permission(self, permission: str) -> bool:
        perms = EXTENDED_ROLES.get(self.role, set())
        return "*" in perms or permission in perms


class AdminAuthManager:
    """Rate-limited offline authentication with optional SQLite persistence, DPAPI TOTP protection, and replay guard."""

    def __init__(
        self,
        db: Any = None,
        *,
        audit: Any = None,
        max_failures: int = 5,
        lockout_sec: float = 60.0,
        session_ttl_sec: float = 1800.0,
    ) -> None:
        self.db = db
        self.audit = audit
        self._accounts: dict[str, AdminAccount] = {}
        self._sessions: dict[str, tuple[str, float]] = {}  # in-memory cache: token -> (username, expires_at)
        self._used_counters: set[tuple[str, int]] = set()
        self._max_failures = max_failures
        self._lockout_sec = lockout_sec
        self._session_ttl = session_ttl_sec
        if self.db is not None:
            self._load_accounts_from_db()

    def _protect_totp(self, secret_b32: Optional[str]) -> tuple[Optional[bytes], int]:
        if not secret_b32:
            return None, 0
        raw = secret_b32.encode("utf-8")
        if _dpapi_available():
            return _dpapi_protect(raw, "CyberShield:TOTP"), 1
        return raw, 0

    def _unprotect_totp(self, blob: Optional[bytes], protected: int) -> Optional[str]:
        if not blob:
            return None
        if protected and _dpapi_available():
            return _dpapi_unprotect(bytes(blob)).decode("utf-8")
        return bytes(blob).decode("utf-8")

    def _load_accounts_from_db(self) -> None:
        if self.db is None:
            return
        rows = self.db.fetch_all("SELECT * FROM admin_accounts WHERE active = 1")
        for r in rows:
            try:
                totp = self._unprotect_totp(r["totp_secret_blob"], int(r["totp_protected"] or 0))
            except Exception:
                totp = None
            self._accounts[r["username"]] = AdminAccount(
                username=r["username"],
                role=r["role"],
                password_hash=r["password_hash"],
                totp_secret=totp,
                recovery_hashes=json.loads(r["recovery_hashes_json"] or "[]"),
                failed_attempts=int(r["failed_attempts"] or 0),
                locked_until=float(r["locked_until"] or 0.0),
            )

    def _persist_account(self, acc: AdminAccount) -> None:
        if self.db is None:
            return
        blob, prot = self._protect_totp(acc.totp_secret)
        now = utc_now_iso()
        self.db.execute(
            """
            INSERT INTO admin_accounts
                (username, role, password_hash, totp_secret_blob, totp_protected,
                 recovery_hashes_json, failed_attempts, locked_until, active, created_at, updated_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?)
            ON CONFLICT(username) DO UPDATE SET
                role = excluded.role,
                password_hash = excluded.password_hash,
                totp_secret_blob = excluded.totp_secret_blob,
                totp_protected = excluded.totp_protected,
                recovery_hashes_json = excluded.recovery_hashes_json,
                failed_attempts = excluded.failed_attempts,
                locked_until = excluded.locked_until,
                updated_at = excluded.updated_at
            """,
            (
                acc.username, acc.role, acc.password_hash, blob, prot,
                json.dumps(acc.recovery_hashes), acc.failed_attempts, acc.locked_until, now, now,
            ),
        )

    def _is_counter_used(self, username: str, counter: int) -> bool:
        if (username, counter) in self._used_counters:
            return True
        if self.db is not None:
            row = self.db.fetch_one(
                "SELECT 1 FROM totp_used_codes WHERE username = ? AND counter = ?", (username, counter)
            )
            return row is not None
        return False

    def _mark_counter_used(self, username: str, counter: int) -> None:
        self._used_counters.add((username, counter))
        if self.db is not None:
            self.db.execute(
                "INSERT OR IGNORE INTO totp_used_codes (username, counter, used_at) VALUES (?, ?, ?)",
                (username, counter, utc_now_iso()),
            )

    def _log(self, actor: str, action: str, target: str, details: Optional[dict[str, Any]] = None) -> None:
        if self.audit is not None:
            self.audit.record(actor, action, "admin_auth", target, details or {})

    def has_any_account(self) -> bool:
        return bool(self._accounts)

    def list_accounts(self) -> list[dict[str, Any]]:
        return [
            {
                "username": a.username,
                "role": a.role,
                "mfa_enabled": bool(a.totp_secret),
                "recovery_codes_remaining": len(a.recovery_hashes),
                "failed_attempts": a.failed_attempts,
                "locked": a.locked_until > time.time(),
            }
            for a in sorted(self._accounts.values(), key=lambda x: x.username)
        ]

    def create_account(
        self,
        username: str,
        password: str,
        role: str,
        *,
        enable_totp: bool = False,
        actor: str = "setup",
    ) -> dict[str, object]:
        user = username.strip()
        if not user:
            raise ValueError("Username cannot be empty.")
        if role not in EXTENDED_ROLES:
            raise ValueError(f"Unknown role: {role}")
        if not password or len(password) < 8:
            raise ValueError("Password must be at least 8 characters.")
        recovery_plain = [secrets.token_hex(6).upper() for _ in range(3)]
        totp = generate_totp_secret() if enable_totp else None
        acc = AdminAccount(
            username=user,
            role=role,
            password_hash=hash_password(password),
            totp_secret=totp,
            recovery_hashes=[hash_password(c) for c in recovery_plain],
        )
        self._accounts[user] = acc
        self._persist_account(acc)
        # Never log plaintext TOTP seed or recovery codes!
        self._log(actor, "admin_account_created", user, {"role": role, "mfa_enabled": enable_totp})
        return {"username": user, "role": role, "totp_secret": totp, "recovery_codes": recovery_plain}

    def enroll_or_replace_mfa(self, username: str, *, actor: str) -> dict[str, object]:
        acc = self._accounts.get(username)
        if not acc:
            raise LookupError(f"Account '{username}' not found.")
        totp = generate_totp_secret()
        recovery_plain = [secrets.token_hex(6).upper() for _ in range(3)]
        acc.totp_secret = totp
        acc.recovery_hashes = [hash_password(c) for c in recovery_plain]
        self._persist_account(acc)
        self._log(actor, "mfa_enrolled", username, {"replaced": True})
        return {"username": username, "totp_secret": totp, "recovery_codes": recovery_plain}

    def authenticate(
        self,
        username: str,
        password: str,
        *,
        totp_code: Optional[str] = None,
        now: Optional[float] = None,
    ) -> tuple[bool, Optional[str], str]:
        ts = now if now is not None else time.time()
        acc = self._accounts.get(username)
        if not acc:
            self._log(username or "unknown", "login_failed", username or "unknown", {"reason": "invalid_credentials"})
            return False, None, "invalid_credentials"
        if acc.locked_until > ts:
            self._log(username, "login_blocked_lockout", username, {"reason": "account_locked"})
            return False, None, "account_locked"
        if not verify_password(password, acc.password_hash):
            acc.failed_attempts += 1
            if acc.failed_attempts >= self._max_failures:
                acc.locked_until = ts + self._lockout_sec
            self._persist_account(acc)
            self._log(username, "login_failed", username, {"reason": "invalid_credentials", "attempts": acc.failed_attempts})
            return False, None, "invalid_credentials"
        if acc.totp_secret:
            matched_counter = match_totp_counter(acc.totp_secret, totp_code, timestamp=ts) if totp_code else None
            if matched_counter is None:
                acc.failed_attempts += 1
                if acc.failed_attempts >= self._max_failures:
                    acc.locked_until = ts + self._lockout_sec
                self._persist_account(acc)
                self._log(username, "login_failed", username, {"reason": "invalid_totp"})
                return False, None, "invalid_totp"
            if self._is_counter_used(username, matched_counter):
                self._log(username, "login_failed", username, {"reason": "totp_replay_rejected"})
                return False, None, "totp_replay"
            self._mark_counter_used(username, matched_counter)

        acc.failed_attempts = 0
        acc.locked_until = 0.0
        self._persist_account(acc)
        token = secrets.token_urlsafe(24)
        exp = ts + self._session_ttl
        self._sessions[token] = (username, exp)
        if self.db is not None:
            self.db.execute(
                "INSERT INTO admin_sessions (token_hash, username, role, created_at, expires_at, revoked) VALUES (?, ?, ?, ?, ?, 0)",
                (_token_hash(token), username, acc.role, ts, exp),
            )
        self._log(username, "login_succeeded", username, {"role": acc.role})
        return True, token, "ok"

    def logout(self, token: Optional[str], *, actor: Optional[str] = None) -> None:
        if not token:
            return
        entry = self._sessions.pop(token, None)
        who = actor or (entry[0] if entry else "unknown")
        if self.db is not None:
            self.db.execute("UPDATE admin_sessions SET revoked = 1 WHERE token_hash = ?", (_token_hash(token),))
        self._log(who, "logout", who)

    def validate_session(self, token: Optional[str], *, now: Optional[float] = None) -> Optional[AdminAccount]:
        if not token:
            return None
        ts = now if now is not None else time.time()
        entry = self._sessions.get(token)
        if entry:
            username, expires = entry
            if ts > expires:
                self.logout(token, actor=username)
                return None
            return self._accounts.get(username)
        if self.db is not None:
            row = self.db.fetch_one(
                "SELECT username, expires_at, revoked FROM admin_sessions WHERE token_hash = ?",
                (_token_hash(token),),
            )
            if not row or int(row["revoked"]) or ts > float(row["expires_at"]):
                return None
            return self._accounts.get(row["username"])
        return None

    def reauthenticate(self, token: str, password: str, *, totp_code: Optional[str] = None, now: Optional[float] = None) -> bool:
        acc = self.validate_session(token, now=now)
        if not acc:
            return False
        if not verify_password(password, acc.password_hash):
            self._log(acc.username, "reauth_failed", acc.username)
            return False
        if acc.totp_secret:
            counter = match_totp_counter(acc.totp_secret, totp_code, timestamp=now) if totp_code else None
            if counter is None or self._is_counter_used(acc.username, counter):
                self._log(acc.username, "reauth_failed", acc.username, {"reason": "invalid_or_replayed_totp"})
                return False
            self._mark_counter_used(acc.username, counter)
        self._log(acc.username, "reauth_succeeded", acc.username)
        return True

    def require_permission(self, token: Optional[str], permission: str, *, now: Optional[float] = None) -> AdminAccount:
        acc = self.validate_session(token, now=now)
        if acc is None:
            raise PermissionError("Authentication required: session missing, expired, or locked.")
        if not acc.has_permission(permission):
            self._log(acc.username, "authorization_denied", permission, {"role": acc.role})
            raise PermissionError(f"Role '{acc.role}' lacks required permission '{permission}'.")
        return acc

    def recover_account(self, username: str, recovery_code: str, new_password: str) -> bool:
        """One-time recovery code reset (zero universal backdoor passwords)."""
        acc = self._accounts.get(username)
        if not acc:
            return False
        code_norm = recovery_code.strip().upper()
        for idx, h in enumerate(acc.recovery_hashes):
            if verify_password(code_norm, h):
                acc.recovery_hashes.pop(idx)
                acc.password_hash = hash_password(new_password)
                acc.failed_attempts = 0
                acc.locked_until = 0.0
                self._persist_account(acc)
                self._log(username, "recovery_code_consumed", username, {"remaining": len(acc.recovery_hashes)})
                return True
        self._log(username, "recovery_failed", username)
        return False
