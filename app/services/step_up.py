"""Step up authentication for sensitive document downloads (spec 0017).

A gated download mints a purpose="step_up" mfa_challenges row and returns it
in the 403 body; the client confirms the TOTP code at the confirm endpoint and
receives a step_up_grants token presented as X-Step-Up-Grant until expiry.
"""

import hashlib
import secrets
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Literal, NoReturn

from fastapi import HTTPException, status
from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import get_settings
from app.models import MfaChallenge, StepUpGrant, User
from app.security import totp
from app.services import audit, lockout, mfa

STEP_UP_ACTION = "auth.step_up"
CHALLENGE_MAX_ATTEMPTS = mfa.CHALLENGE_MAX_ATTEMPTS

GrantState = Literal["valid", "absent", "invalid", "expired"]
ConfirmOutcome = Literal["ok", "invalid", "locked"]


def _hash_token(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def _aware(dt: datetime) -> datetime:
    return dt if dt.tzinfo is not None else dt.replace(tzinfo=UTC)


async def grant_status(db: AsyncSession, actor: User, token: str | None) -> GrantState:
    """Classify an X-Step-Up-Grant header value for the audit detail."""
    if not token:
        return "absent"
    row = (
        await db.execute(select(StepUpGrant).where(StepUpGrant.token_hash == _hash_token(token)))
    ).scalar_one_or_none()
    if row is None or row.user_id != actor.id:
        return "invalid"
    if _aware(row.expires_at) <= datetime.now(UTC):
        return "expired"
    return "valid"


async def deny_with_challenge(
    db: AsyncSession,
    actor: User,
    *,
    action: str,
    doc_id,
    grant_state: GrantState,
    details: dict | None = None,
) -> NoReturn:
    """Issue a step up challenge and audit it plus the download denial atomically.

    Always raises 403 with the challenge payload; the challenge row, the
    auth.step_up issue row, and the download denial commit in one transaction.
    """
    snapshot = audit.actor_kwargs(actor)

    async def attempt(session: AsyncSession):
        token, ttl = await mfa.create_challenge(session, actor, purpose="step_up")
        await audit.append(
            session,
            action=STEP_UP_ACTION,
            outcome="allowed",
            target_type="user",
            target_id=str(actor.id),
            details={"stage": "issue"},
            **snapshot,
        )
        denial = {"reason": "step_up_required", "grant": grant_state, **(details or {})}
        await audit.append(
            session,
            action=action,
            outcome="denied",
            target_type="document",
            target_id=str(doc_id),
            details=denial,
            **snapshot,
        )
        return token, ttl

    try:
        token, ttl = await audit.transact(db, attempt)
    except audit.AuditChainFork:
        raise HTTPException(status.HTTP_500_INTERNAL_SERVER_ERROR) from None
    raise HTTPException(
        status.HTTP_403_FORBIDDEN,
        detail={
            "reason": "step_up_required",
            "challenge_token": token,
            "expires_in": ttl,
        },
    )


@dataclass
class ConfirmResult:
    outcome: ConfirmOutcome
    grant_token: str | None = None
    expires_in: int = 0
    retry_after: int = 0


async def confirm(
    db: AsyncSession, *, actor: User, challenge_token: str, code: str
) -> ConfirmResult:
    """Exchange a step up challenge plus TOTP code for a grant token."""
    now = datetime.now(UTC)
    challenge = (
        await db.execute(
            select(MfaChallenge).where(
                MfaChallenge.token_hash == _hash_token(challenge_token),
                MfaChallenge.purpose == "step_up",
            )
        )
    ).scalar_one_or_none()
    snapshot = audit.actor_kwargs(actor)

    async def deny(reason: str, status_hint: str = "invalid") -> ConfirmResult:
        await audit.append(
            db,
            action=STEP_UP_ACTION,
            outcome="denied",
            target_type="user",
            target_id=str(actor.id),
            details={"stage": "confirm", "reason": reason},
            **snapshot,
        )
        await db.commit()
        if status_hint == "locked":
            return ConfirmResult(
                outcome="locked",
                retry_after=lockout.retry_after_seconds(actor, now),
            )
        return ConfirmResult(outcome="invalid")

    if challenge is None:
        return await deny("challenge_invalid")
    if challenge.consumed_at is not None or challenge.attempts >= CHALLENGE_MAX_ATTEMPTS:
        return await deny("challenge_consumed")
    if _aware(challenge.expires_at) <= now:
        return await deny("expired_challenge")
    if challenge.user_id != actor.id:
        return await deny("challenge_invalid")
    if not actor.is_active or actor.totp_enabled_at is None:
        return await deny("user_unavailable")
    if lockout.is_locked(actor, now):
        return await deny("locked", status_hint="locked")

    secret = totp.open_secret(actor.totp_secret_encrypted) if actor.totp_secret_encrypted else ""
    step = totp.verify_code(secret, code, actor.totp_last_counter) if secret else None
    if step is None:
        challenge.attempts += 1
        lockout.record_failure(actor, now=now)
        if challenge.attempts >= CHALLENGE_MAX_ATTEMPTS:
            challenge.consumed_at = now
        await deny("invalid_code")
        return ConfirmResult(outcome="invalid")

    challenge_id = challenge.id
    actor_id = actor.id
    grant_token = secrets.token_urlsafe(32)
    ttl = get_settings().step_up_ttl_seconds

    async def attempt(session: AsyncSession) -> ConfirmResult:
        fresh_challenge = await session.get(MfaChallenge, challenge_id)
        fresh_user = await session.get(User, actor_id)
        assert fresh_challenge is not None and fresh_user is not None
        fresh_challenge.consumed_at = datetime.now(UTC)
        fresh_user.totp_last_counter = step
        lockout.record_success(fresh_user)
        session.add(
            StepUpGrant(
                user_id=actor_id,
                token_hash=_hash_token(grant_token),
                created_at=datetime.now(UTC),
                expires_at=datetime.now(UTC) + timedelta(seconds=ttl),
            )
        )
        await audit.append(
            session,
            action=STEP_UP_ACTION,
            outcome="allowed",
            target_type="user",
            target_id=str(actor_id),
            details={"stage": "confirm"},
            **audit.actor_kwargs(fresh_user),
        )
        return ConfirmResult(outcome="ok", grant_token=grant_token, expires_in=ttl)

    try:
        return await audit.transact(db, attempt)
    except audit.AuditChainFork:
        raise HTTPException(status.HTTP_500_INTERNAL_SERVER_ERROR) from None


async def revoke_for_user(session: AsyncSession, user_id) -> None:
    """Delete a user's grants and pending step up challenges (spec 0017 AC-11)."""
    await session.execute(delete(StepUpGrant).where(StepUpGrant.user_id == user_id))
    await session.execute(
        delete(MfaChallenge).where(
            MfaChallenge.user_id == user_id,
            MfaChallenge.purpose == "step_up",
            MfaChallenge.consumed_at.is_(None),
        )
    )
