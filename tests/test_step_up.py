"""API acceptance tests for step up auth on sensitive downloads (spec 0017)."""

import json
from datetime import UTC, datetime, timedelta

import pyotp
from httpx import ASGITransport, AsyncClient
from sqlalchemy import select
from test_api import (
    audit_rows,
    auth_client,
    login,
    make_admin,
    make_user,
    step_up,
    upload_doc,
)

from app.core.config import get_settings
from app.main import app
from app.models import (
    ClassificationLevel,
    MfaChallenge,
    StepUpGrant,
    User,
)
from app.security import totp as totp_security

PASSWORD = "correct horse battery"
NEW_PASSWORD = "new horse battery staple"


def new_client() -> AsyncClient:
    return AsyncClient(transport=ASGITransport(app=app), base_url="http://test")


async def challenge_for(client: AsyncClient, doc_id: str, version_number: int | None = None) -> str:
    """Trigger the gate and return the minted challenge token."""
    url = (
        f"/v1/documents/{doc_id}/versions/{version_number}/content"
        if version_number is not None
        else f"/v1/documents/{doc_id}/content"
    )
    denied = await client.get(url)
    assert denied.status_code == 403, denied.text
    body = denied.json()["detail"]
    assert body["reason"] == "step_up_required"
    return body["challenge_token"]


async def confirm_step_up(client: AsyncClient, challenge: str, code: str):
    return await client.post(
        "/v1/auth/step-up/confirm",
        json={"challenge_token": challenge, "code": code},
    )


async def fresh_code(session_factory, username: str, offset_steps: int = 1) -> str:
    """TOTP code one step ahead of the counter login verify consumed."""
    async with session_factory() as session:
        user = (await session.execute(select(User).where(User.username == username))).scalar_one()
        secret = totp_security.open_secret(user.totp_secret_encrypted)
    step = int(datetime.now(UTC).timestamp() // 30) + offset_steps
    return pyotp.TOTP(secret).at(for_time=datetime.fromtimestamp(step * 30, UTC))


async def step_up_challenges(session_factory, user_id) -> list[MfaChallenge]:
    async with session_factory() as session:
        result = await session.execute(
            select(MfaChallenge).where(
                MfaChallenge.user_id == user_id, MfaChallenge.purpose == "step_up"
            )
        )
        return list(result.scalars().all())


async def step_up_grants(session_factory, user_id) -> list[StepUpGrant]:
    async with session_factory() as session:
        result = await session.execute(select(StepUpGrant).where(StepUpGrant.user_id == user_id))
        return list(result.scalars().all())


async def user_id_for(session_factory, username: str):
    async with session_factory() as session:
        user = (await session.execute(select(User).where(User.username == username))).scalar_one()
        return user.id


# AC-2, AC-4, AC-7, AC-9: challenge, confirm, reusable grant, audit rows
async def test_sensitive_download_step_up_roundtrip(client, session_factory):
    settings = get_settings()
    await make_user(session_factory, "su_owner", clearance=ClassificationLevel.SECRET)
    await auth_client(client, "su_owner")
    doc_id = (await upload_doc(client, content=b"secret plans")).json()["id"]

    denied = await client.get(f"/v1/documents/{doc_id}/content")
    assert denied.status_code == 403
    body = denied.json()["detail"]
    assert body["reason"] == "step_up_required"
    assert body["expires_in"] == settings.mfa_challenge_ttl_seconds
    challenge = body["challenge_token"]

    user_id = await user_id_for(session_factory, "su_owner")
    challenges = await step_up_challenges(session_factory, user_id)
    assert len(challenges) == 1
    assert challenges[0].consumed_at is None

    rows = await audit_rows(session_factory)
    issue = [r for r in rows if r.action == "auth.step_up"]
    assert len(issue) == 1 and issue[0].outcome == "allowed"
    assert issue[0].details["stage"] == "issue"
    denial = [r for r in rows if r.action == "document.download" and r.outcome == "denied"]
    assert len(denial) == 1
    assert denial[0].details["reason"] == "step_up_required"
    assert denial[0].details["grant"] == "absent"

    confirm = await confirm_step_up(
        client, challenge, await fresh_code(session_factory, "su_owner")
    )
    assert confirm.status_code == 200, confirm.text
    grant = confirm.json()
    assert grant["expires_in"] == settings.step_up_ttl_seconds
    grant_token = grant["grant_token"]
    assert "set-cookie" not in confirm.headers

    challenges = await step_up_challenges(session_factory, user_id)
    assert challenges[0].consumed_at is not None
    grants = await step_up_grants(session_factory, user_id)
    assert len(grants) == 1
    assert grants[0].token_hash != grant_token

    rows = await audit_rows(session_factory)
    confirm_rows = [
        r for r in rows if r.action == "auth.step_up" and r.details.get("stage") == "confirm"
    ]
    assert len(confirm_rows) == 1 and confirm_rows[0].outcome == "allowed"

    content = await client.get(
        f"/v1/documents/{doc_id}/content",
        headers={"X-Step-Up-Grant": grant_token},
    )
    assert content.status_code == 200
    assert content.content == b"secret plans"

    # The grant is reusable for any sensitive download until expiry (AC-7).
    second = await upload_doc(client, title="second", content=b"more secrets")
    second_id = second.json()["id"]
    again = await client.get(
        f"/v1/documents/{second_id}/content",
        headers={"X-Step-Up-Grant": grant_token},
    )
    assert again.status_code == 200
    assert again.content == b"more secrets"

    rows = await audit_rows(session_factory)
    downloads = [r for r in rows if r.action == "document.download" and r.outcome == "allowed"]
    assert len(downloads) == 2


# AC-3: classifications 1 to 3 never consult the grant
async def test_low_classification_downloads_never_challenge(client, session_factory):
    await make_user(session_factory, "low_u", clearance=ClassificationLevel.UNCLASSIFIED)
    await make_user(session_factory, "conf_u", clearance=ClassificationLevel.CONFIDENTIAL)
    await auth_client(client, "low_u")
    unclassified_id = (await upload_doc(client, content=b"public")).json()["id"]
    response = await client.get(
        f"/v1/documents/{unclassified_id}/content",
        headers={"X-Step-Up-Grant": "bogus"},
    )
    assert response.status_code == 200
    assert response.content == b"public"

    conf_client = new_client()
    await auth_client(conf_client, "conf_u")
    conf_id = (await upload_doc(conf_client, content=b"confidential")).json()["id"]
    response = await conf_client.get(
        f"/v1/documents/{conf_id}/content",
        headers={"X-Step-Up-Grant": "bogus"},
    )
    assert response.status_code == 200
    assert response.content == b"confidential"
    await conf_client.aclose()

    rows = await audit_rows(session_factory)
    assert not [r for r in rows if r.action == "auth.step_up"]


# AC-2: newest challenge wins, earlier tokens die
async def test_newest_step_up_challenge_wins(client, session_factory):
    await make_user(session_factory, "nw_owner", clearance=ClassificationLevel.SECRET)
    await auth_client(client, "nw_owner")
    doc_id = (await upload_doc(client, content=b"rotate me")).json()["id"]

    first = await challenge_for(client, doc_id)
    second = await challenge_for(client, doc_id)
    assert first != second

    user_id = await user_id_for(session_factory, "nw_owner")
    live = [c for c in await step_up_challenges(session_factory, user_id) if c.consumed_at is None]
    assert len(live) == 1

    stale = await confirm_step_up(client, first, await fresh_code(session_factory, "nw_owner"))
    assert stale.status_code == 401

    fresh = await confirm_step_up(client, second, await fresh_code(session_factory, "nw_owner"))
    assert fresh.status_code == 200, fresh.text


# AC-5: unknown, expired, consumed, and cross user challenge failures
async def test_confirm_rejects_unknown_expired_consumed_and_foreign(client, session_factory):
    await make_user(session_factory, "cf_owner", clearance=ClassificationLevel.SECRET)
    await make_user(session_factory, "cf_other", clearance=ClassificationLevel.SECRET)
    await auth_client(client, "cf_owner")
    other = new_client()
    await auth_client(other, "cf_other")
    doc_id = (await upload_doc(client, content=b"gate me")).json()["id"]

    unknown = await confirm_step_up(client, "not-a-real-token", "123456")
    assert unknown.status_code == 401

    challenge = await challenge_for(client, doc_id)
    foreign = await confirm_step_up(other, challenge, await fresh_code(session_factory, "cf_other"))
    assert foreign.status_code == 401

    async with session_factory() as session:
        row = (
            await session.execute(select(MfaChallenge).where(MfaChallenge.purpose == "step_up"))
        ).scalar_one()
        row.expires_at = datetime.now(UTC) - timedelta(seconds=1)
        await session.commit()
    expired = await confirm_step_up(
        client, challenge, await fresh_code(session_factory, "cf_owner")
    )
    assert expired.status_code == 401

    challenge = await challenge_for(client, doc_id)
    good = await confirm_step_up(client, challenge, await fresh_code(session_factory, "cf_owner"))
    assert good.status_code == 200, good.text
    reused = await confirm_step_up(client, challenge, await fresh_code(session_factory, "cf_owner"))
    assert reused.status_code == 401
    await other.aclose()

    rows = await audit_rows(session_factory)
    denied = [
        r
        for r in rows
        if r.action == "auth.step_up"
        and r.outcome == "denied"
        and r.details.get("stage") == "confirm"
    ]
    reasons = [r.details["reason"] for r in denied]
    assert reasons.count("challenge_invalid") >= 2
    assert "expired_challenge" in reasons
    assert "challenge_consumed" in reasons


# AC-5: wrong codes burn attempts, the fifth consumes the challenge
async def test_wrong_codes_eventually_consume_challenge(client, session_factory):
    await make_user(session_factory, "wc_owner", clearance=ClassificationLevel.SECRET)
    await auth_client(client, "wc_owner")
    doc_id = (await upload_doc(client, content=b"try me")).json()["id"]
    challenge = await challenge_for(client, doc_id)

    for _ in range(5):
        bad = await confirm_step_up(client, challenge, "000000")
        assert bad.status_code == 401

    user_id = await user_id_for(session_factory, "wc_owner")
    challenges = await step_up_challenges(session_factory, user_id)
    assert challenges[0].attempts == 5
    assert challenges[0].consumed_at is not None

    # Even a valid code cannot revive a consumed challenge.
    blocked = await confirm_step_up(
        client, challenge, await fresh_code(session_factory, "wc_owner")
    )
    assert blocked.status_code == 401

    rows = await audit_rows(session_factory)
    invalid = [
        r
        for r in rows
        if r.action == "auth.step_up"
        and r.outcome == "denied"
        and r.details.get("reason") == "invalid_code"
    ]
    assert len(invalid) == 5
    assert all(r.details["stage"] == "confirm" for r in invalid)


# AC-5: five failures lock the account and confirm answers 429
async def test_locked_account_gets_429_with_retry(client, session_factory):
    await make_user(session_factory, "lk_owner", clearance=ClassificationLevel.SECRET)
    await auth_client(client, "lk_owner")
    doc_id = (await upload_doc(client, content=b"lock me")).json()["id"]
    first = await challenge_for(client, doc_id)

    for _ in range(5):
        assert (await confirm_step_up(client, first, "000000")).status_code == 401

    second = await challenge_for(client, doc_id)
    locked = await confirm_step_up(client, second, await fresh_code(session_factory, "lk_owner"))
    assert locked.status_code == 429, locked.text
    body = locked.json()["detail"]
    assert body["reason"] == "locked"
    assert body["retry_after_seconds"] > 0

    rows = await audit_rows(session_factory)
    locked_rows = [
        r
        for r in rows
        if r.action == "auth.step_up"
        and r.outcome == "denied"
        and r.details.get("reason") == "locked"
    ]
    assert len(locked_rows) == 1
    assert locked_rows[0].details["stage"] == "confirm"


# AC-6: a TOTP code consumed by an earlier confirm cannot be replayed
async def test_totp_replay_is_rejected(client, session_factory):
    await make_user(session_factory, "rp_owner", clearance=ClassificationLevel.SECRET)
    await auth_client(client, "rp_owner")
    doc_id = (await upload_doc(client, content=b"replay me")).json()["id"]

    code = await fresh_code(session_factory, "rp_owner")
    first = await challenge_for(client, doc_id)
    assert (await confirm_step_up(client, first, code)).status_code == 200

    second = await challenge_for(client, doc_id)
    replay = await confirm_step_up(client, second, code)
    assert replay.status_code == 401

    rows = await audit_rows(session_factory)
    replay_rows = [
        r
        for r in rows
        if r.action == "auth.step_up"
        and r.outcome == "denied"
        and r.details.get("reason") == "invalid_code"
    ]
    assert len(replay_rows) == 1


# AC-8: bogus, foreign, and expired grants all read as no grant
async def test_grant_states_recorded_on_denial(client, session_factory):
    await make_user(session_factory, "gs_a", clearance=ClassificationLevel.SECRET)
    await make_user(session_factory, "gs_b", clearance=ClassificationLevel.SECRET)
    await auth_client(client, "gs_a")
    b_client = new_client()
    await auth_client(b_client, "gs_b")

    doc_a = (await upload_doc(client, content=b"a secret")).json()["id"]
    doc_b = (await upload_doc(b_client, content=b"b secret")).json()["id"]

    bogus = await client.get(
        f"/v1/documents/{doc_a}/content", headers={"X-Step-Up-Grant": "garbage"}
    )
    assert bogus.status_code == 403

    grant_a = await step_up(client, "gs_a", doc_a)
    foreign = await b_client.get(
        f"/v1/documents/{doc_b}/content", headers={"X-Step-Up-Grant": grant_a}
    )
    assert foreign.status_code == 403

    user_a = await user_id_for(session_factory, "gs_a")
    async with session_factory() as session:
        grant_row = (
            await session.execute(select(StepUpGrant).where(StepUpGrant.user_id == user_a))
        ).scalar_one()
        grant_row.expires_at = datetime.now(UTC) - timedelta(seconds=1)
        await session.commit()
    expired = await client.get(
        f"/v1/documents/{doc_a}/content", headers={"X-Step-Up-Grant": grant_a}
    )
    assert expired.status_code == 403
    await b_client.aclose()

    rows = await audit_rows(session_factory)
    denials = [
        r
        for r in rows
        if r.action == "document.download"
        and r.outcome == "denied"
        and r.details.get("reason") == "step_up_required"
    ]
    grants = [r.details["grant"] for r in denials]
    assert grants.count("invalid") >= 2
    assert "expired" in grants


# AC-10: login and step up challenge tokens cannot cross purposes
async def test_challenge_purpose_isolation(client, session_factory):
    await make_user(session_factory, "pi_owner", clearance=ClassificationLevel.SECRET)
    await auth_client(client, "pi_owner")
    doc_id = (await upload_doc(client, content=b"isolated")).json()["id"]

    pending_login = await login(new_client(), "pi_owner")
    login_token = pending_login.json()["pending_token"]
    cross = await confirm_step_up(client, login_token, "123456")
    assert cross.status_code == 401

    step_token = await challenge_for(client, doc_id)
    verify = await client.post(
        "/v1/auth/mfa/verify",
        json={"pending_token": step_token, "code": "123456"},
    )
    assert verify.status_code == 401

    rows = await audit_rows(session_factory)
    step_denied = [
        r
        for r in rows
        if r.action == "auth.step_up" and r.details.get("reason") == "challenge_invalid"
    ]
    assert len(step_denied) == 1


# AC-12: share admitted reads still gate at SECRET and above
async def test_share_admitted_secret_download_still_gates(client, session_factory):
    await make_user(session_factory, "sh_owner2", clearance=ClassificationLevel.SECRET)
    grantee = await make_user(session_factory, "sh_grantee2")
    owner = new_client()
    await auth_client(owner, "sh_owner2")
    doc_id = (await upload_doc(owner, content=b"shared secret")).json()["id"]
    share = await owner.post(f"/v1/documents/{doc_id}/shares", json={"user_id": str(grantee.id)})
    assert share.status_code in (200, 201), share.text

    await auth_client(client, "sh_grantee2")
    denied = await client.get(f"/v1/documents/{doc_id}/content")
    assert denied.status_code == 403
    assert denied.json()["detail"]["reason"] == "step_up_required"

    # A CONFIDENTIAL share read never challenges (AC-3 + AC-12).
    await make_user(session_factory, "sh_owner3", clearance=ClassificationLevel.CONFIDENTIAL)
    conf_owner = new_client()
    await auth_client(conf_owner, "sh_owner3")
    conf_doc = (await upload_doc(conf_owner, content=b"conf shared")).json()["id"]
    share2 = await conf_owner.post(
        f"/v1/documents/{conf_doc}/shares", json={"user_id": str(grantee.id)}
    )
    assert share2.status_code in (200, 201), share2.text
    low = await client.get(f"/v1/documents/{conf_doc}/content")
    assert low.status_code == 200
    assert low.content == b"conf shared"
    await owner.aclose()
    await conf_owner.aclose()


# AC-10 deepened: minting one purpose never deletes the other purpose's
# pending challenges (login verify and step up confirm share the counter,
# so survival is proven by reaching the code check, not by success)
async def test_challenge_purposes_do_not_delete_each_other(client, session_factory):
    await make_user(session_factory, "pp_owner", clearance=ClassificationLevel.SECRET)
    await auth_client(client, "pp_owner")
    doc_id = (await upload_doc(client, content=b"preserve me")).json()["id"]

    step_token = await challenge_for(client, doc_id)
    # A fresh login mints a login purpose challenge; it must not kill step_up.
    raw = await client.post("/v1/auth/login", json={"username": "pp_owner", "password": PASSWORD})
    login_pending = raw.json()["pending_token"]
    bad = await confirm_step_up(client, step_token, "000000")
    assert bad.status_code == 401

    rows = await audit_rows(session_factory)
    assert any(
        r.action == "auth.step_up"
        and r.outcome == "denied"
        and r.details.get("reason") == "invalid_code"
        for r in rows
    )

    # Minting a step up challenge must not kill the pending login challenge.
    await challenge_for(client, doc_id)
    verify = await client.post(
        "/v1/auth/mfa/verify",
        json={
            "pending_token": login_pending,
            "code": await fresh_code(session_factory, "pp_owner"),
        },
    )
    assert verify.status_code == 200, verify.text


# AC-4: the confirm route validates its request shape
async def test_confirm_request_validation(client, session_factory):
    await make_user(session_factory, "val_user")
    await auth_client(client, "val_user")

    empty = await client.post("/v1/auth/step-up/confirm", json={})
    assert empty.status_code == 422
    short_code = await client.post(
        "/v1/auth/step-up/confirm",
        json={"challenge_token": "tok", "code": "12345"},
    )
    assert short_code.status_code == 422
    empty_token = await client.post(
        "/v1/auth/step-up/confirm",
        json={"challenge_token": "", "code": "123456"},
    )
    assert empty_token.status_code == 422


# AC-13: anonymous 401, unenrolled hits the enrollment gate under auth.step_up
async def test_confirm_auth_and_enrollment_gate(client, session_factory):
    anon = new_client()
    response = await anon.post(
        "/v1/auth/step-up/confirm",
        json={"challenge_token": "x", "code": "123456"},
    )
    assert response.status_code == 401
    await anon.aclose()

    await make_user(session_factory, "un_user", enrolled=False)
    await auth_client(client, "un_user")
    gated = await client.post(
        "/v1/auth/step-up/confirm",
        json={"challenge_token": "x", "code": "123456"},
    )
    assert gated.status_code == 403

    rows = await audit_rows(session_factory)
    gate_rows = [r for r in rows if r.action == "auth.step_up" and r.outcome == "denied"]
    assert len(gate_rows) == 1
    assert gate_rows[0].details["reason"] == "mfa_enrollment_required"


# AC-11: disable, password reset, and MFA reset revoke grants and challenges
async def test_security_events_revoke_step_up_state(client, session_factory):
    await make_admin(session_factory, "su_admin")
    admin = new_client()
    await auth_client(admin, "su_admin")

    async def seeded_user(name: str):
        await make_user(session_factory, name, clearance=ClassificationLevel.SECRET)
        actor = new_client()
        await auth_client(actor, name)
        doc_id = (await upload_doc(actor, content=b"revoke me")).json()["id"]
        await step_up(actor, name, doc_id)
        await challenge_for(actor, doc_id)
        uid = await user_id_for(session_factory, name)
        assert len(await step_up_grants(session_factory, uid)) == 1
        assert (
            len(
                [c for c in await step_up_challenges(session_factory, uid) if c.consumed_at is None]
            )
            == 1
        )
        await actor.aclose()
        return uid

    disabled_id = await seeded_user("rv_disable")
    reset_id = await seeded_user("rv_reset")
    mfa_id = await seeded_user("rv_mfa")

    off = await admin.post(f"/v1/users/{disabled_id}/disable")
    assert off.status_code == 204, off.text
    pw = await admin.post(
        f"/v1/users/{reset_id}/reset-password", json={"new_password": NEW_PASSWORD}
    )
    assert pw.status_code == 204, pw.text
    mfa_reset = await admin.post(f"/v1/users/{mfa_id}/mfa/reset")
    assert mfa_reset.status_code == 204, mfa_reset.text

    for uid in (disabled_id, reset_id, mfa_id):
        assert await step_up_grants(session_factory, uid) == []
        pending = [
            c for c in await step_up_challenges(session_factory, uid) if c.consumed_at is None
        ]
        assert pending == []

    # A re-enabled user downloads re challenge instead of reusing state.
    on = await admin.post(f"/v1/users/{disabled_id}/enable")
    assert on.status_code == 204, on.text
    # The earlier step up confirm pushed totp_last_counter one step ahead;
    # clear it so the fresh login's current step code is not replay rejected.
    async with session_factory() as session:
        revived_user = (
            await session.execute(select(User).where(User.username == "rv_disable"))
        ).scalar_one()
        revived_user.totp_last_counter = None
        await session.commit()
    revived = new_client()
    await auth_client(revived, "rv_disable")
    doc_id = (await revived.get("/v1/documents")).json()["documents"][0]["id"]
    denied = await revived.get(f"/v1/documents/{doc_id}/content")
    assert denied.status_code == 403
    assert denied.json()["detail"]["reason"] == "step_up_required"
    await revived.aclose()
    await admin.aclose()


# AC-14: tokens and codes never appear in audit details
async def test_audit_details_never_contain_tokens(client, session_factory):
    await make_user(session_factory, "hy_owner", clearance=ClassificationLevel.SECRET)
    await auth_client(client, "hy_owner")
    doc_id = (await upload_doc(client, content=b"hygiene")).json()["id"]

    code = await fresh_code(session_factory, "hy_owner")
    challenge = await challenge_for(client, doc_id)
    confirm = await confirm_step_up(client, challenge, code)
    assert confirm.status_code == 200, confirm.text
    grant_token = confirm.json()["grant_token"]
    await client.get(
        f"/v1/documents/{doc_id}/content",
        headers={"X-Step-Up-Grant": grant_token},
    )
    await confirm_step_up(client, "bogus-token", "000000")

    rows = await audit_rows(session_factory)
    for row in rows:
        blob = json.dumps(row.details, sort_keys=True)
        for secret_value in (challenge, grant_token, code):
            assert secret_value not in blob


# AC-1 (partial): the model carries the migration shape the Alembic file adds
def test_step_up_schema_shape():
    purpose = MfaChallenge.__table__.c.purpose
    assert purpose.nullable is False
    assert purpose.server_default is not None
    assert "login" in str(purpose.server_default.arg)
    checks = [
        c for c in MfaChallenge.__table__.constraints if c.__class__.__name__ == "CheckConstraint"
    ]
    assert any("purpose" in str(c.sqltext) for c in checks)

    columns = set(StepUpGrant.__table__.c.keys())
    assert {"id", "user_id", "token_hash", "created_at", "expires_at"} <= columns
    assert StepUpGrant.__table__.c.token_hash.unique is True
