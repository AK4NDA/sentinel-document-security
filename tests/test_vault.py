"""API acceptance tests for vault browse and discovery (spec 0016)."""

from httpx import ASGITransport, AsyncClient
from test_api import (
    audit_rows,
    auth_client,
    denied_rows,
    login,
    make_admin,
    make_user,
    upload_doc,
)

from app.main import app
from app.models import ClassificationLevel, UserRole


def new_client() -> AsyncClient:
    return AsyncClient(transport=ASGITransport(app=app), base_url="http://test")


async def browse(client: AsyncClient, **params):
    return await client.get("/v1/vault", params=params)


async def setup_vault(session_factory):
    """Two SECRET owners, one UNCLASSIFIED owner, one UNCLASSIFIED viewer.

    Returns (clients dict, ids dict, viewer user). doc_a stays unshared above
    the viewer's clearance, doc_b is shared to the viewer, doc_c is cleared,
    doc_v is the viewer's own upload.
    """
    await make_user(session_factory, "vowner_a", clearance=ClassificationLevel.SECRET)
    await make_user(session_factory, "vowner_b", clearance=ClassificationLevel.SECRET)
    await make_user(session_factory, "vowner_c")
    viewer = await make_user(session_factory, "vviewer")

    clients = {}
    for name in ("vowner_a", "vowner_b", "vowner_c", "vviewer"):
        c = new_client()
        await auth_client(c, name)
        clients[name] = c

    ids = {}
    ids["doc_a"] = (
        await upload_doc(clients["vowner_a"], title="Alpha vault", content=b"alpha body")
    ).json()["id"]
    ids["doc_b"] = (
        await upload_doc(clients["vowner_b"], title="Bravo vault", content=b"bravo body")
    ).json()["id"]
    ids["doc_c"] = (
        await upload_doc(clients["vowner_c"], title="Charlie vault", content=b"charlie body")
    ).json()["id"]
    ids["doc_v"] = (
        await upload_doc(clients["vviewer"], title="Victor vault", content=b"victor body")
    ).json()["id"]

    grant = await clients["vowner_b"].post(
        f"/v1/documents/{ids['doc_b']}/shares", json={"user_id": str(viewer.id)}
    )
    assert grant.status_code == 201, grant.text
    return clients, ids, viewer


# AC-1, AC-2, AC-3: the readable union with per row access basis


async def test_browse_unions_own_cleared_and_shared(client, session_factory):
    clients, ids, viewer = await setup_vault(session_factory)
    viewer_client = clients["vviewer"]

    # File the viewer's own doc so folder_id scrub can be checked.
    folder = (
        await viewer_client.post("/v1/folders", json={"name": "VFolder", "classification": 1})
    ).json()
    filed = await viewer_client.patch(
        f"/v1/documents/{ids['doc_v']}", json={"folder_id": folder["id"]}
    )
    assert filed.status_code == 200, filed.text

    response = await browse(viewer_client)
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["total"] == 3
    assert body["limit"] == 50 and body["offset"] == 0
    rows = {d["id"]: d for d in body["documents"]}
    assert set(rows) == {ids["doc_v"], ids["doc_b"], ids["doc_c"]}
    assert ids["doc_a"] not in rows

    own = rows[ids["doc_v"]]
    assert own["is_owner"] is True
    assert own["access"] == "own"
    assert own["owner_username"] == "vviewer"
    assert own["owner_id"] == str(viewer.id)
    assert own["folder_id"] == folder["id"]
    assert own["classification"] == 1

    shared = rows[ids["doc_b"]]
    assert shared["is_owner"] is False
    assert shared["access"] == "shared"
    assert shared["owner_username"] == "vowner_b"
    assert shared["classification"] == 4
    assert shared["folder_id"] is None

    cleared = rows[ids["doc_c"]]
    assert cleared["is_owner"] is False
    assert cleared["access"] == "clearance"
    assert cleared["owner_username"] == "vowner_c"
    assert cleared["folder_id"] is None

    for c in clients.values():
        await c.aclose()


# AC-4: filters and validation


async def test_browse_filters_classification_owner_and_validation(client, session_factory):
    clients, ids, _ = await setup_vault(session_factory)
    viewer_client = clients["vviewer"]

    secret = await browse(viewer_client, classification=4)
    assert secret.status_code == 200
    assert [d["id"] for d in secret.json()["documents"]] == [ids["doc_b"]]
    assert secret.json()["total"] == 1

    unclassified = await browse(viewer_client, classification=1)
    assert unclassified.status_code == 200
    assert {d["id"] for d in unclassified.json()["documents"]} == {
        ids["doc_v"],
        ids["doc_c"],
    }

    by_owner = await browse(viewer_client, owner="VOWNER_B")
    assert by_owner.status_code == 200
    assert [d["id"] for d in by_owner.json()["documents"]] == [ids["doc_b"]]

    combined = await browse(viewer_client, classification=4, owner="vowner_b")
    assert combined.json()["total"] == 1
    empty_combo = await browse(viewer_client, classification=1, owner="vowner_b")
    assert empty_combo.json()["documents"] == []
    assert empty_combo.json()["total"] == 0

    unknown = await browse(viewer_client, owner="no_such_user")
    assert unknown.status_code == 200
    assert unknown.json()["documents"] == []
    assert unknown.json()["total"] == 0

    for params in (
        {"classification": 0},
        {"classification": 6},
        {"classification": "high"},
        {"limit": 0},
        {"limit": 201},
        {"offset": -1},
    ):
        response = await browse(viewer_client, **params)
        assert response.status_code == 422, (params, response.status_code)

    for c in clients.values():
        await c.aclose()


# AC-5: ordering, limit, offset, total


async def test_browse_pagination_ordering_and_total(client, session_factory):
    await make_user(session_factory, "vpage")
    viewer_client = new_client()
    await auth_client(viewer_client, "vpage")

    ids = []
    for i in range(3):
        ids.append(
            (
                await upload_doc(viewer_client, title=f"Page {i}", content=f"body {i}".encode())
            ).json()["id"]
        )

    first = await browse(viewer_client, limit=2)
    assert first.status_code == 200
    body = first.json()
    assert body["total"] == 3 and body["limit"] == 2 and body["offset"] == 0
    assert len(body["documents"]) == 2
    # updated_at desc: newest upload first.
    assert [d["id"] for d in body["documents"]] == [ids[2], ids[1]]

    second = await browse(viewer_client, limit=2, offset=2)
    assert [d["id"] for d in second.json()["documents"]] == [ids[0]]
    assert second.json()["total"] == 3

    past_end = await browse(viewer_client, offset=10)
    assert past_end.json()["documents"] == []
    assert past_end.json()["total"] == 3

    await viewer_client.aclose()


# AC-6: visibility is live; revoked shares and deletes disappear


async def test_browse_visibility_tracks_revocation_and_delete(client, session_factory):
    clients, ids, viewer = await setup_vault(session_factory)
    viewer_client = clients["vviewer"]

    before = await browse(viewer_client)
    assert ids["doc_b"] in {d["id"] for d in before.json()["documents"]}

    revoke = await clients["vowner_b"].delete(f"/v1/documents/{ids['doc_b']}/shares/{viewer.id}")
    assert revoke.status_code == 204, revoke.text

    after = await browse(viewer_client)
    assert ids["doc_b"] not in {d["id"] for d in after.json()["documents"]}
    assert after.json()["total"] == 2
    # Even filtered lookups cannot surface it.
    filtered = await browse(viewer_client, classification=4)
    assert filtered.json()["documents"] == []

    delete = await clients["vowner_c"].delete(f"/v1/documents/{ids['doc_c']}")
    assert delete.status_code == 204, delete.text
    final = await browse(viewer_client)
    assert ids["doc_c"] not in {d["id"] for d in final.json()["documents"]}
    assert final.json()["total"] == 1

    for c in clients.values():
        await c.aclose()


# AC-7: audit row shape plus role, gate, and auth denials


async def test_browse_audit_row_and_denials(client, session_factory):
    clients, _, _ = await setup_vault(session_factory)
    viewer_client = clients["vviewer"]

    response = await browse(viewer_client, classification=4, owner="vowner_b")
    assert response.status_code == 200
    rows = [
        r
        for r in await audit_rows(session_factory)
        if r.action == "document.browse" and r.outcome == "allowed"
    ]
    assert len(rows) == 1
    assert rows[0].actor_username == "vviewer"
    assert rows[0].target_type == "endpoint"
    assert rows[0].target_id == "/v1/vault"
    assert rows[0].details == {
        "classification": 4,
        "owner": "vowner_b",
        "total": 1,
    }

    unfiltered = await browse(viewer_client)
    assert unfiltered.status_code == 200
    rows = [
        r
        for r in await audit_rows(session_factory)
        if r.action == "document.browse" and r.outcome == "allowed"
    ]
    assert len(rows) == 2
    assert rows[-1].details == {"classification": None, "owner": None, "total": 3}

    await make_admin(session_factory, "vaultadmin")
    await make_user(session_factory, "vauditor", role=UserRole.AUDITOR)
    for name in ("vaultadmin", "vauditor"):
        c = new_client()
        await auth_client(c, name)
        denied = await browse(c)
        assert denied.status_code == 403, (name, denied.status_code)
        await c.aclose()

    role_denials = await denied_rows(session_factory, "document.browse")
    assert len(role_denials) == 2
    assert all(r.details["reason"] == "role" for r in role_denials)

    anon = await client.get("/v1/vault")
    assert anon.status_code == 401

    await make_user(session_factory, "vunenrolled", enrolled=False)
    await login(client, "vunenrolled")
    gated = await client.get("/v1/vault")
    assert gated.status_code == 403
    gate_rows = [
        r
        for r in await audit_rows(session_factory)
        if r.action == "document.browse"
        and r.outcome == "denied"
        and r.details.get("reason") == "mfa_enrollment_required"
    ]
    assert len(gate_rows) == 1

    for c in clients.values():
        await c.aclose()


# AC-8: search covers the same readable set


async def test_search_finds_share_admitted_doc_above_clearance(client, session_factory):
    clients, ids, viewer = await setup_vault(session_factory)
    viewer_client = clients["vviewer"]

    found = await viewer_client.get("/v1/documents/search", params={"q": "bravo"})
    assert found.status_code == 200, found.text
    assert found.json()["total"] == 1
    assert found.json()["documents"][0]["id"] == ids["doc_b"]

    # doc_a shares the term space but stays above clearance with no share.
    hidden = await viewer_client.get("/v1/documents/search", params={"q": "alpha"})
    assert hidden.json()["total"] == 0

    # Search audit details keep the {"q", "total"} shape.
    search_rows = [
        r
        for r in await audit_rows(session_factory)
        if r.action == "document.search" and r.outcome == "allowed"
    ]
    assert search_rows[-1].details == {"q": "alpha", "total": 0}

    revoke = await clients["vowner_b"].delete(f"/v1/documents/{ids['doc_b']}/shares/{viewer.id}")
    assert revoke.status_code == 204
    gone = await viewer_client.get("/v1/documents/search", params={"q": "bravo"})
    assert gone.json()["total"] == 0

    # AC-9 regression: shares/mine still lists only actively shared docs.
    mine = await viewer_client.get("/v1/shares/mine")
    assert mine.status_code == 200
    assert mine.json()["documents"] == []

    for c in clients.values():
        await c.aclose()


# AC-1 edge: an owned document above a lowered clearance is hidden


async def test_browse_hides_own_doc_above_lowered_clearance(client, session_factory):
    officer = await make_user(session_factory, "vlower", clearance=ClassificationLevel.SECRET)
    officer_client = new_client()
    await auth_client(officer_client, "vlower")
    doc_id = (await upload_doc(officer_client, title="Secret plan")).json()["id"]

    before = await browse(officer_client)
    assert doc_id in {d["id"] for d in before.json()["documents"]}

    await make_admin(session_factory, "vloweradmin")
    admin_client = new_client()
    await auth_client(admin_client, "vloweradmin")
    patch = await admin_client.patch(
        f"/v1/users/{officer.id}", json={"clearance": ClassificationLevel.UNCLASSIFIED}
    )
    assert patch.status_code == 200, patch.text

    after = await browse(officer_client)
    assert doc_id not in {d["id"] for d in after.json()["documents"]}
    assert after.json()["total"] == 0
    # A direct read denies the same way.
    assert (await officer_client.get(f"/v1/documents/{doc_id}")).status_code == 403

    await officer_client.aclose()
    await admin_client.aclose()


# AC-3 edge: an active share below the caller's clearance reports clearance


async def test_browse_access_is_clearance_when_share_not_needed(client, session_factory):
    clients, ids, _ = await setup_vault(session_factory)
    # vowner_b shares doc_b with vowner_a, whose SECRET clearance already admits it.
    boss_client = clients["vowner_a"]
    from sqlalchemy import select

    from app.models import User

    async with session_factory() as session:
        boss = (
            await session.execute(select(User.id).where(User.username == "vowner_a"))
        ).scalar_one()
    grant = await clients["vowner_b"].post(
        f"/v1/documents/{ids['doc_b']}/shares", json={"user_id": str(boss)}
    )
    assert grant.status_code == 201, grant.text

    response = await browse(boss_client)
    assert response.status_code == 200
    rows = {d["id"]: d for d in response.json()["documents"]}
    assert rows[ids["doc_b"]]["access"] == "clearance"

    for c in clients.values():
        await c.aclose()


# Invariant: documents with no current version never appear


async def test_browse_excludes_versionless_document(client, session_factory):
    from sqlalchemy import select

    from app.models import Document, User

    await make_user(session_factory, "vnone")
    viewer_client = new_client()
    await auth_client(viewer_client, "vnone")
    real = (await upload_doc(viewer_client, title="Real doc")).json()["id"]

    async with session_factory() as session:
        owner = (
            await session.execute(select(User.id).where(User.username == "vnone"))
        ).scalar_one()
        session.add(Document(title="No version", owner_id=owner))
        await session.commit()

    response = await browse(viewer_client)
    assert response.status_code == 200
    assert [d["id"] for d in response.json()["documents"]] == [real]
    assert response.json()["total"] == 1

    await viewer_client.aclose()
