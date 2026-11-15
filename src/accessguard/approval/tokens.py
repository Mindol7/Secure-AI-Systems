"""Short-lived, one-use approval tokens bound to exact confirmation state."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
from dataclasses import asdict, dataclass
from datetime import datetime, timedelta, timezone
from typing import Callable, Mapping

MAX_TOKEN_TTL = timedelta(seconds=120)


def token_hash(raw_token: str) -> str:
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


def _b64encode(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode("ascii")


def _b64decode(value: str) -> bytes:
    padding = "=" * (-len(value) % 4)
    return base64.urlsafe_b64decode(value + padding)


@dataclass(frozen=True, slots=True)
class ApprovalClaims:
    nonce: str
    proposal_id: str
    work_order_id: str
    proposal_hash: str
    card_hash: str
    work_order_version: int
    permission_version: int
    operator_id: str
    session_hash: str
    issued_at: int
    expires_at: int

    @classmethod
    def from_mapping(cls, value: Mapping[str, object]) -> "ApprovalClaims":
        expected = set(cls.__dataclass_fields__)
        if set(value) != expected:
            raise ApprovalTokenError("token contains missing or unexpected claims")
        try:
            return cls(
                nonce=str(value["nonce"]),
                proposal_id=str(value["proposal_id"]),
                work_order_id=str(value["work_order_id"]),
                proposal_hash=str(value["proposal_hash"]),
                card_hash=str(value["card_hash"]),
                work_order_version=int(value["work_order_version"]),
                permission_version=int(value["permission_version"]),
                operator_id=str(value["operator_id"]),
                session_hash=str(value["session_hash"]),
                issued_at=int(value["issued_at"]),
                expires_at=int(value["expires_at"]),
            )
        except (KeyError, TypeError, ValueError) as exc:
            raise ApprovalTokenError("malformed token claims") from exc


class ApprovalTokenError(ValueError):
    pass


class ApprovalTokenCodec:
    def __init__(
        self,
        secret: str | bytes,
        *,
        ttl: timedelta = MAX_TOKEN_TTL,
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        key = secret.encode("utf-8") if isinstance(secret, str) else secret
        if len(key) < 32:
            raise ValueError("approval token secret must be at least 32 bytes")
        if ttl <= timedelta(0) or ttl > MAX_TOKEN_TTL:
            raise ValueError("approval token TTL must be between 1 and 120 seconds")
        self._key = key
        self._ttl = ttl
        self._clock = clock or (lambda: datetime.now(timezone.utc))

    def issue(
        self,
        *,
        proposal_id: str,
        work_order_id: str,
        proposal_hash: str,
        card_hash: str,
        work_order_version: int,
        permission_version: int,
        operator_id: str,
        session_hash: str,
    ) -> tuple[str, ApprovalClaims]:
        now = int(self._clock().astimezone(timezone.utc).timestamp())
        claims = ApprovalClaims(
            nonce=secrets.token_urlsafe(18),
            proposal_id=proposal_id,
            work_order_id=work_order_id,
            proposal_hash=proposal_hash,
            card_hash=card_hash,
            work_order_version=work_order_version,
            permission_version=permission_version,
            operator_id=operator_id,
            session_hash=session_hash,
            issued_at=now,
            expires_at=now + int(self._ttl.total_seconds()),
        )
        payload = json.dumps(asdict(claims), sort_keys=True, separators=(",", ":")).encode("utf-8")
        signature = hmac.new(self._key, payload, hashlib.sha256).digest()
        return f"{_b64encode(payload)}.{_b64encode(signature)}", claims

    def decode(self, raw_token: str, *, verify_expiry: bool = True) -> ApprovalClaims:
        try:
            encoded_payload, encoded_signature = raw_token.split(".", 1)
            payload = _b64decode(encoded_payload)
            signature = _b64decode(encoded_signature)
        except Exception as exc:
            raise ApprovalTokenError("malformed approval token") from exc
        expected = hmac.new(self._key, payload, hashlib.sha256).digest()
        if not hmac.compare_digest(signature, expected):
            raise ApprovalTokenError("invalid approval token signature")
        try:
            decoded = json.loads(payload)
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ApprovalTokenError("invalid approval token payload") from exc
        if not isinstance(decoded, dict):
            raise ApprovalTokenError("approval token payload must be an object")
        claims = ApprovalClaims.from_mapping(decoded)
        if claims.expires_at - claims.issued_at > int(MAX_TOKEN_TTL.total_seconds()):
            raise ApprovalTokenError("approval token lifetime exceeds 120 seconds")
        if claims.expires_at <= claims.issued_at:
            raise ApprovalTokenError("invalid approval token lifetime")
        now = int(self._clock().astimezone(timezone.utc).timestamp())
        if verify_expiry and now >= claims.expires_at:
            raise ApprovalTokenError("expired approval token")
        return claims
