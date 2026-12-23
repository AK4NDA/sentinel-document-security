"""API acceptance tests for document folders (spec 0014)."""

import uuid
from datetime import UTC, datetime

import pyotp
from httpx import ASGITransport, AsyncClient
from sqlalchemy import select, update
from test_api import step_up

from app.main import app
from app.models import (
    AuditLog,
    ClassificationLevel,
    DocumentVersion,
    User,
    UserRole,
)
from app.security import totp as totp_security
from app.security.passwords import hash_password

PASSWORD = "correct horse battery"


async def make_user(
    session_factory,
    username: str,
    *,
    role: UserRole = UserRole.USER,
    clearance: ClassificationLevel = ClassificationLevel.UNCLASSIFIED,
    password: str = PASSWORD,
    enrolled: bool = True,
) -> User:
    async with session_factory() as session:
        secret = totp_security.generate_secret() if enrolled else None
        user = User(
            username=username,
            email=f"{username}@example.com",
            password_hash=hash_password(password),
            role=role,
            clearance=clearance,
            is_active=True,
            totp_secret_encrypted=totp_security.seal_secret(secret) if secret else None,
            totp_enabled_at=datetime.now(UTC) if enrolled else None,
        )
        session.add(user)
        await session.commit()
        await session.refresh(user)
        return user


async def totp_code(session_factory, username: str) -> str:
    async with session_factory() as session:
        user = (await session.execute(select(User).where(User.username == username))).scalar_one()
        secret = totp_security.open_secret(user.totp_secret_encrypted)
    return pyotp.TOTP(secret).now()


async def auth_client(client: AsyncClient, username: str) -> AsyncClient:
    import conftest

    response = await client.post(
        "/v1/auth/login", json={"username": username, "password": PASSWORD}
    )
    assert response.status_code == 200, response.text
    body = response.json()
    if body.get("mfa_required"):
        verify = await client.post(
            "/v1/auth/mfa/verify",
            json={
                "pending_token": body["pending_token"],
                "code": await totp_code(conftest.SESSION_FACTORY, username),
            },
        )
        assert verify.status_code == 200, verify.text
    return client


async def new_client() -> AsyncClient:
    return AsyncClient(transport=ASGITransport(app=app), base_url="http://test")


async def audit_rows(session_factory, action: str | None = None) -> list[AuditLog]:
    async with session_factory() as session:
        stmt = select(AuditLog).order_by(AuditLog.seq)
        if action:
            stmt = stmt.where(AuditLog.action == action)
        return list((await session.execute(stmt)).scalars().all())


async def denied_rows(session_factory, action: str) -> list[AuditLog]:
    rows = await audit_rows(session_factory, action)
    return [r for r in rows if r.outcome == "denied"]


async def create_folder(client: AsyncClient, name="Ops", classification=1, expect=201) -> dict:
    response = await client.post(
        "/v1/folders", json={"name": name, "classification": classification}
    )
    assert response.status_code == expect, response.text
    return response.json() if expect < 300 else {}


async def upload_doc(
    client: AsyncClient,
    title="Doc",
    content=b"data",
    folder_id: str | None = None,
):
    data = {"title": title}
    if folder_id is not None:
        data["folder_id"] = folder_id
    return await client.post(
        "/v1/documents",
        files={"file": ("doc.txt", content, "text/plain")},
        data=data,
    )


async def set_clearance(session_factory, username: str, level: ClassificationLevel) -> None:
    async with session_factory() as session:
        await session.execute(update(User).where(User.username == username).values(clearance=level))
        await session.commit()


# AC-1, AC-11: create, validation, uniqueness, clearance cap


async def test_create_folder_201_and_audited(client, session_factory):
    await make_user(session_factory, "off1", clearance=ClassificationLevel.SECRET)
    await auth_client(client, "off1")

    folder = await create_folder(client, name="Ops", classification=4)

    assert folder["name"] == "Ops"
    assert folder["classification"] == 4
    assert "name_lower" not in folder
    rows = await audit_rows(session_factory, "folder.create")
    assert len(rows) == 1 and rows[0].outcome == "allowed"
    assert rows[0].details["name"] == "Ops"


async def test_create_folder_above_clearance_403_audited(client, session_factory):
    await make_user(session_factory, "off2", clearance=ClassificationLevel.CONFIDENTIAL)
    await auth_client(client, "off2")

    await create_folder(client, classification=5, expect=403)

    rows = await denied_rows(session_factory, "folder.create")
    assert len(rows) == 1 and rows[0].details["reason"] == "clearance"


async def test_create_folder_duplicate_name_case_insensitive_409(client, session_factory):
    await make_user(session_factory, "off3")
    await auth_client(client, "off3")
    await create_folder(client, name="Reports")

    await create_folder(client, name="reports", expect=409)
    await create_folder(client, name="REPORTS", expect=409)


async def test_create_folder_blank_and_bad_level_422(client, session_factory):
    await make_user(session_factory, "off4")
    await auth_client(client, "off4")

    assert (
        await client.post("/v1/folders", json={"name": "   ", "classification": 1})
    ).status_code == 422
    assert (
        await client.post("/v1/folders", json={"name": "X", "classification": 9})
    ).status_code == 422


# AC-2, AC-3: list and get, owner scoping


async def test_list_folders_only_own_with_document_count(client, session_factory):
    await make_user(session_factory, "owna", clearance=ClassificationLevel.SECRET)
    await make_user(session_factory, "ownb")
    a = await new_client()
    b = await new_client()
    await auth_client(a, "owna")
    await auth_client(b, "ownb")

    f1 = await create_folder(a, name="Low", classification=1)
    await create_folder(a, name="High", classification=4)
    await create_folder(b, name="Theirs", classification=1)
    up = await upload_doc(a, folder_id=f1["id"])
    assert up.status_code == 201, up.text

    listing = await a.get("/v1/folders")
    assert listing.status_code == 200
    folders = {f["name"]: f for f in listing.json()["folders"]}
    assert set(folders) == {"Low", "High"}
    assert folders["Low"]["document_count"] == 1
    assert folders["High"]["document_count"] == 0

    theirs = await b.get("/v1/folders")
    assert [f["name"] for f in theirs.json()["folders"]] == ["Theirs"]
    await a.aclose()
    await b.aclose()


async def test_folder_get_owner_only_404(client, session_factory):
    await make_user(session_factory, "geta")
    await make_user(session_factory, "getb")
    a = await new_client()
    b = await new_client()
    await auth_client(a, "geta")
    await auth_client(b, "getb")
    folder = await create_folder(a)

    assert (await a.get(f"/v1/folders/{folder['id']}")).status_code == 200
    assert (await b.get(f"/v1/folders/{folder['id']}")).status_code == 404
    assert (await a.get(f"/v1/folders/{uuid.uuid4()}")).status_code == 404
    await a.aclose()
    await b.aclose()


async def test_admin_and_auditor_denied_folder_routes(client, session_factory):
    await make_user(session_factory, "adm1", role=UserRole.ADMIN)
    await make_user(session_factory, "aud1", role=UserRole.AUDITOR)
    for name in ("adm1", "aud1"):
        c = await new_client()
        await auth_client(c, name)
        assert (await c.get("/v1/folders")).status_code == 403
        assert (
            await c.post("/v1/folders", json={"name": "X", "classification": 1})
        ).status_code == 403
        await c.aclose()


# AC-4: patch rename and relevel


async def test_patch_folder_rename_and_relevel(client, session_factory):
    await make_user(session_factory, "pat1", clearance=ClassificationLevel.TOP_SECRET)
    await auth_client(client, "pat1")
    folder = await create_folder(client, name="Old", classification=2)

    renamed = await client.patch(f"/v1/folders/{folder['id']}", json={"name": "New"})
    assert renamed.status_code == 200
    assert renamed.json()["name"] == "New"

    relevel = await client.patch(f"/v1/folders/{folder['id']}", json={"classification": 5})
    assert relevel.status_code == 200
    assert relevel.json()["classification"] == 5

    lowered = await client.patch(
        f"/v1/folders/{folder['id']}",
        json={"name": "Final", "classification": 1},
    )
    assert lowered.status_code == 200
    assert lowered.json()["name"] == "Final"
    assert lowered.json()["classification"] == 1

    rows = await audit_rows(session_factory, "folder.update")
    assert len(rows) == 3
    assert rows[-1].details["classification"] == {"from": 5, "to": 1}


async def test_patch_folder_relevel_above_clearance_403(client, session_factory):
    await make_user(session_factory, "pat2", clearance=ClassificationLevel.SECRET)
    await auth_client(client, "pat2")
    folder = await create_folder(client, classification=2)

    response = await client.patch(f"/v1/folders/{folder['id']}", json={"classification": 5})
    assert response.status_code == 403
    assert (await denied_rows(session_factory, "folder.update"))[0].details["reason"] == "clearance"


async def test_patch_folder_empty_body_422_and_dup_409(client, session_factory):
    await make_user(session_factory, "pat3")
    await auth_client(client, "pat3")
    folder = await create_folder(client, name="Solo")
    await create_folder(client, name="Taken")

    assert (await client.patch(f"/v1/folders/{folder['id']}", json={})).status_code == 422
    assert (
        await client.patch(f"/v1/folders/{folder['id']}", json={"name": "taken"})
    ).status_code == 409


# AC-5: delete guards


async def test_delete_folder_empty_ok_nonempty_409(client, session_factory):
    await make_user(session_factory, "del1", clearance=ClassificationLevel.SECRET)
    await auth_client(client, "del1")
    folder = await create_folder(client, classification=3)
    up = await upload_doc(client, folder_id=folder["id"])
    assert up.status_code == 201

    blocked = await client.delete(f"/v1/folders/{folder['id']}")
    assert blocked.status_code == 409
    assert (await denied_rows(session_factory, "folder.delete"))[0].details["reason"] == "not_empty"

    doc_id = up.json()["id"]
    moved = await client.patch(f"/v1/documents/{doc_id}", json={"folder_id": None})
    assert moved.status_code == 200

    deleted = await client.delete(f"/v1/folders/{folder['id']}")
    assert deleted.status_code == 204
    assert (await client.get(f"/v1/folders/{folder['id']}")).status_code == 404
    rows = await audit_rows(session_factory, "folder.delete")
    assert [r.outcome for r in rows] == ["denied", "allowed"]


async def test_delete_folder_counts_unreadable_docs(client, session_factory):
    """A doc above the owner's current clearance still blocks delete (AC-5)."""
    await make_user(session_factory, "del2", clearance=ClassificationLevel.TOP_SECRET)
    await auth_client(client, "del2")
    folder = await create_folder(client, classification=1)
    up = await upload_doc(client, folder_id=folder["id"])
    assert up.status_code == 201
    await set_clearance(session_factory, "del2", ClassificationLevel.UNCLASSIFIED)

    # Folder level 1 is still open; the doc (class 5) is now unreadable but
    # still counts toward the non empty guard.
    assert (await client.delete(f"/v1/folders/{folder['id']}")).status_code == 409


# AC-6, AC-7, AC-8: filing and contents


async def test_upload_into_folder_and_contents_listing(client, session_factory):
    await make_user(session_factory, "fil1", clearance=ClassificationLevel.SECRET)
    await auth_client(client, "fil1")
    folder = await create_folder(client, name="Filed", classification=2)

    up = await upload_doc(client, title="Inside", folder_id=folder["id"])
    assert up.status_code == 201, up.text
    assert up.json()["folder_id"] == folder["id"]

    contents = await client.get(f"/v1/folders/{folder['id']}/documents")
    assert contents.status_code == 200
    body = contents.json()
    assert body["total"] == 1
    assert body["documents"][0]["title"] == "Inside"
    assert body["documents"][0]["folder_id"] == folder["id"]


async def test_upload_folder_validation_404_and_403(client, session_factory):
    await make_user(session_factory, "fil2", clearance=ClassificationLevel.SECRET)
    await make_user(session_factory, "fil3")
    a = await new_client()
    b = await new_client()
    await auth_client(a, "fil2")
    await auth_client(b, "fil3")
    own = await create_folder(a, classification=2)
    foreign = await create_folder(b, name="Foreign", classification=1)

    assert (await upload_doc(a, folder_id=str(uuid.uuid4()))).status_code == 404
    assert (await upload_doc(a, folder_id=foreign["id"])).status_code == 404

    # Folder at the actor's own clearance level is fileable.
    own_high = await create_folder(a, name="Edge", classification=4)
    ok = await upload_doc(a, folder_id=own_high["id"])
    assert ok.status_code == 201
    assert (await upload_doc(a, folder_id=own["id"])).status_code == 201
    await a.aclose()
    await b.aclose()


async def test_upload_into_folder_above_clearance_403(client, session_factory):
    await make_user(session_factory, "fil4", clearance=ClassificationLevel.TOP_SECRET)
    await auth_client(client, "fil4")
    folder = await create_folder(client, name="Deep", classification=5)
    await set_clearance(session_factory, "fil4", ClassificationLevel.SECRET)

    response = await upload_doc(client, folder_id=folder["id"])
    assert response.status_code == 403
    rows = await denied_rows(session_factory, "document.upload")
    assert rows and rows[-1].details["reason"] == "clearance"


async def test_move_document_file_unfile_and_audit(client, session_factory):
    await make_user(session_factory, "mov1", clearance=ClassificationLevel.SECRET)
    await auth_client(client, "mov1")
    folder = await create_folder(client, classification=2)
    other = await create_folder(client, name="Other", classification=1)
    up = await upload_doc(client)
    doc_id = up.json()["id"]
    assert up.json()["folder_id"] is None

    filed = await client.patch(f"/v1/documents/{doc_id}", json={"folder_id": folder["id"]})
    assert filed.status_code == 200
    assert filed.json()["folder_id"] == folder["id"]

    moved = await client.patch(f"/v1/documents/{doc_id}", json={"folder_id": other["id"]})
    assert moved.status_code == 200
    assert moved.json()["folder_id"] == other["id"]

    unfiled = await client.patch(f"/v1/documents/{doc_id}", json={"folder_id": None})
    assert unfiled.status_code == 200
    assert unfiled.json()["folder_id"] is None

    rows = await audit_rows(session_factory, "document.move")
    assert len(rows) == 3
    assert rows[0].details == {
        "from_folder_id": None,
        "to_folder_id": folder["id"],
    }
    assert rows[-1].details["to_folder_id"] is None

    # Filing never creates a version.
    async with session_factory() as session:
        count = (
            (
                await session.execute(
                    select(DocumentVersion).where(DocumentVersion.document_id == uuid.UUID(doc_id))
                )
            )
            .scalars()
            .all()
        )
        assert len(count) == 1


async def test_move_denials(client, session_factory):
    await make_user(session_factory, "mov2", clearance=ClassificationLevel.SECRET)
    await make_user(session_factory, "mov3")
    a = await new_client()
    b = await new_client()
    await auth_client(a, "mov2")
    await auth_client(b, "mov3")
    folder = await create_folder(a, classification=2)
    foreign = await create_folder(b, name="Theirs", classification=1)
    up = await upload_doc(a)
    doc_id = up.json()["id"]

    # Foreign folder and missing folder -> 404; foreign doc -> 404.
    assert (
        await a.patch(f"/v1/documents/{doc_id}", json={"folder_id": foreign["id"]})
    ).status_code == 404
    assert (
        await a.patch(f"/v1/documents/{doc_id}", json={"folder_id": str(uuid.uuid4())})
    ).status_code == 404
    foreign_doc = await upload_doc(b)
    assert (
        await a.patch(
            f"/v1/documents/{foreign_doc.json()['id']}",
            json={"folder_id": folder["id"]},
        )
    ).status_code == 404
    # Doc not writable: lower clearance below the doc's class (SECRET=4 -> 1).
    await set_clearance(session_factory, "mov2", ClassificationLevel.UNCLASSIFIED)
    assert (
        await a.patch(f"/v1/documents/{doc_id}", json={"folder_id": folder["id"]})
    ).status_code == 403
    await a.aclose()
    await b.aclose()


async def test_folder_contents_clearance_gate_and_read_filter(client, session_factory):
    """Owner sees shell always; contents need folder level; docs filtered by read."""
    await make_user(session_factory, "gate1", clearance=ClassificationLevel.TOP_SECRET)
    await auth_client(client, "gate1")
    folder = await create_folder(client, name="Compartment", classification=3)
    # Two docs: one class 5 (uploaded at TOP_SECRET), folder at 3.
    up5 = await upload_doc(client, title="Deep", content=b"x")
    assert up5.status_code == 201

    # File the class 5 doc requires folder level <= clearance: folder is 3,
    # doc class is 5 but filing rule checks folder level only -> allowed.
    filed = await client.patch(
        f"/v1/documents/{up5.json()['id']}", json={"folder_id": folder["id"]}
    )
    assert filed.status_code == 200, filed.text

    # Now drop clearance to 2: folder level 3 blocks contents entirely.
    await set_clearance(session_factory, "gate1", ClassificationLevel.RESTRICTED)
    denied = await client.get(f"/v1/folders/{folder['id']}/documents")
    assert denied.status_code == 403
    rows = await denied_rows(session_factory, "folder.access")
    assert rows and rows[-1].details["reason"] == "insufficient_clearance"
    # Shell still lists.
    listing = await client.get("/v1/folders")
    assert any(f["name"] == "Compartment" for f in listing.json()["folders"])

    # Raise to 3: folder opens but the class 5 doc is filtered out.
    await set_clearance(session_factory, "gate1", ClassificationLevel.CONFIDENTIAL)
    contents = await client.get(f"/v1/folders/{folder['id']}/documents")
    assert contents.status_code == 200
    assert contents.json()["total"] == 0


async def test_folder_documents_pagination(client, session_factory):
    await make_user(session_factory, "pg1")
    await auth_client(client, "pg1")
    folder = await create_folder(client, classification=1)
    for i in range(3):
        up = await upload_doc(client, title=f"d{i}", folder_id=folder["id"])
        assert up.status_code == 201

    page = await client.get(
        f"/v1/folders/{folder['id']}/documents", params={"limit": 2, "offset": 0}
    )
    assert page.status_code == 200
    body = page.json()
    assert body["total"] == 3 and len(body["documents"]) == 2
    rest = await client.get(
        f"/v1/folders/{folder['id']}/documents", params={"limit": 2, "offset": 2}
    )
    assert len(rest.json()["documents"]) == 1


# AC-9, AC-10: list filter, response shape, share regression


async def test_documents_list_folder_filter(client, session_factory):
    await make_user(session_factory, "flt1")
    await auth_client(client, "flt1")
    folder = await create_folder(client, classification=1)
    in_folder = await upload_doc(client, title="in", folder_id=folder["id"])
    loose = await upload_doc(client, title="loose")
    assert in_folder.status_code == 201 and loose.status_code == 201

    scoped = await client.get("/v1/documents", params={"folder_id": folder["id"]})
    assert [d["title"] for d in scoped.json()["documents"]] == ["in"]

    unfiled = await client.get("/v1/documents", params={"folder_id": "none"})
    assert [d["title"] for d in unfiled.json()["documents"]] == ["loose"]

    bad = await client.get("/v1/documents", params={"folder_id": "nope"})
    assert bad.status_code == 422


async def test_share_grantee_sees_doc_but_no_folder_identity(client, session_factory):
    await make_user(session_factory, "shr1", clearance=ClassificationLevel.TOP_SECRET)
    await make_user(session_factory, "shr2", clearance=ClassificationLevel.UNCLASSIFIED)
    a = await new_client()
    b = await new_client()
    await auth_client(a, "shr1")
    await auth_client(b, "shr2")
    folder = await create_folder(a, name="Hidden", classification=5)
    up = await upload_doc(a, folder_id=folder["id"])
    doc_id = up.json()["id"]

    async with session_factory() as session:
        grantee = (await session.execute(select(User).where(User.username == "shr2"))).scalar_one()
    grant = await a.post(f"/v1/documents/{doc_id}/shares", json={"user_id": str(grantee.id)})
    assert grant.status_code in (200, 201), grant.text

    # Grantee downloads above-clearance doc via share; folder stays hidden.
    step_grant = await step_up(b, "shr2", doc_id)
    assert (
        await b.get(f"/v1/documents/{doc_id}/content", headers={"X-Step-Up-Grant": step_grant})
    ).status_code == 200
    assert (await b.get("/v1/folders")).json()["folders"] == []
    mine = await b.get("/v1/shares/mine")
    assert mine.status_code == 200
    assert "folder" not in str(mine.json()).lower()
    await a.aclose()
    await b.aclose()


# AC-1 edges: name trimming and length bounds


async def test_create_folder_trims_name_and_bounds_length(client, session_factory):
    await make_user(session_factory, "edge1")
    await auth_client(client, "edge1")

    padded = await create_folder(client, name="  Padded  ", classification=1)
    assert padded["name"] == "Padded"

    longest = "N" * 200
    ok = await create_folder(client, name=longest, classification=1)
    assert ok["name"] == longest

    too_long = await client.post("/v1/folders", json={"name": "N" * 201, "classification": 1})
    assert too_long.status_code == 422
    bad_level = await client.post("/v1/folders", json={"name": "Zero", "classification": 0})
    assert bad_level.status_code == 422


# AC-4 edges: invalid classification on patch


async def test_patch_folder_invalid_classification_422(client, session_factory):
    await make_user(session_factory, "edge2")
    await auth_client(client, "edge2")
    folder = await create_folder(client)

    assert (
        await client.patch(f"/v1/folders/{folder['id']}", json={"classification": 9})
    ).status_code == 422
    assert (
        await client.patch(f"/v1/folders/{folder['id']}", json={"name": "N" * 201})
    ).status_code == 422


# AC-2: document_count counts only documents the caller can read


async def test_folder_document_count_excludes_unreadable(client, session_factory):
    await make_user(session_factory, "cnt1", clearance=ClassificationLevel.TOP_SECRET)
    await auth_client(client, "cnt1")
    folder = await create_folder(client, name="Counted", classification=1)
    up = await upload_doc(client, folder_id=folder["id"])
    assert up.status_code == 201  # doc pinned to class 5

    listing = await client.get("/v1/folders")
    assert listing.json()["folders"][0]["document_count"] == 1

    # Drop clearance: the class 5 doc is no longer readable, so it must not count.
    await set_clearance(session_factory, "cnt1", ClassificationLevel.UNCLASSIFIED)
    listing = await client.get("/v1/folders")
    folders = listing.json()["folders"]
    assert [f["name"] for f in folders] == ["Counted"]
    assert folders[0]["document_count"] == 0

    # Contents endpoint agrees: folder level 1 still open, doc filtered out.
    contents = await client.get(f"/v1/folders/{folder['id']}/documents")
    assert contents.status_code == 200
    assert contents.json()["total"] == 0


# AC-6: folder reads and contents listings are audited


async def test_folder_reads_are_audited(client, session_factory):
    await make_user(session_factory, "aud1")
    await auth_client(client, "aud1")
    folder = await create_folder(client, classification=1)

    assert (await client.get(f"/v1/folders/{folder['id']}")).status_code == 200
    assert (await client.get(f"/v1/folders/{folder['id']}/documents")).status_code == 200

    reads = await audit_rows(session_factory, "folder.read")
    assert len(reads) == 1 and reads[0].outcome == "allowed"
    docs = await audit_rows(session_factory, "folder.documents")
    assert len(docs) == 1 and docs[0].outcome == "allowed"


# AC-7, AC-8: filing denied when the folder sits above the actor's clearance


async def test_filing_into_folder_above_clearance_403(client, session_factory):
    await make_user(session_factory, "fil5", clearance=ClassificationLevel.UNCLASSIFIED)
    await auth_client(client, "fil5")
    up = await upload_doc(client)  # class 1 doc
    assert up.status_code == 201

    # Raise clearance to build a class 5 folder, then drop back to SECRET.
    await set_clearance(session_factory, "fil5", ClassificationLevel.TOP_SECRET)
    folder = await create_folder(client, name="Vault", classification=5)
    await set_clearance(session_factory, "fil5", ClassificationLevel.SECRET)

    moved = await client.patch(f"/v1/documents/{up.json()['id']}", json={"folder_id": folder["id"]})
    assert moved.status_code == 403
    denied = await denied_rows(session_factory, "document.move")
    assert denied and denied[-1].details["folder_classification"] == 5

    uploaded = await upload_doc(client, folder_id=folder["id"])
    assert uploaded.status_code == 403
    denied = await denied_rows(session_factory, "document.upload")
    assert denied and denied[-1].details["reason"] == "clearance"


# AC-10: folder level never gates document access outside the folder listing


async def test_folder_level_never_gates_document_access(client, session_factory):
    await make_user(session_factory, "gate2", clearance=ClassificationLevel.UNCLASSIFIED)
    await auth_client(client, "gate2")
    up = await upload_doc(client, title="Open")  # class 1 doc
    assert up.status_code == 201
    doc_id = up.json()["id"]

    # File it into a class 5 folder while cleared for Top Secret, then drop back.
    await set_clearance(session_factory, "gate2", ClassificationLevel.TOP_SECRET)
    folder = await create_folder(client, name="Sealed", classification=5)
    filed = await client.patch(f"/v1/documents/{doc_id}", json={"folder_id": folder["id"]})
    assert filed.status_code == 200, filed.text
    await set_clearance(session_factory, "gate2", ClassificationLevel.UNCLASSIFIED)

    # Folder contents are gated by the folder level...
    assert (await client.get(f"/v1/folders/{folder['id']}/documents")).status_code == 403
    # ...but the document itself stays readable under the normal rules.
    meta = await client.get(f"/v1/documents/{doc_id}")
    assert meta.status_code == 200
    assert meta.json()["folder_id"] == folder["id"]
    content = await client.get(f"/v1/documents/{doc_id}/content")
    assert content.status_code == 200
    listing = await client.get("/v1/documents")
    assert doc_id in [d["id"] for d in listing.json()["documents"]]


# AC-12: folder_id survives edits, restores, and document deletion frees the folder


async def test_folder_id_survives_edit_and_restore(client, session_factory):
    await make_user(session_factory, "ver1", clearance=ClassificationLevel.SECRET)
    await auth_client(client, "ver1")
    folder = await create_folder(client, classification=2)
    up = await upload_doc(client, folder_id=folder["id"], content=b"v1")
    assert up.status_code == 201
    doc_id = up.json()["id"]

    edit = await client.post(
        f"/v1/documents/{doc_id}/versions",
        files={"file": ("doc.txt", b"v2", "text/plain")},
    )
    assert edit.status_code == 201, edit.text
    assert edit.json()["folder_id"] == folder["id"]

    restore = await client.post(f"/v1/documents/{doc_id}/versions/1/restore")
    assert restore.status_code == 201, restore.text
    assert restore.json()["folder_id"] == folder["id"]


async def test_delete_document_frees_folder(client, session_factory):
    await make_user(session_factory, "ver2")
    await auth_client(client, "ver2")
    folder = await create_folder(client, classification=1)
    up = await upload_doc(client, folder_id=folder["id"])
    doc_id = up.json()["id"]

    blocked = await client.delete(f"/v1/folders/{folder['id']}")
    assert blocked.status_code == 409

    deleted = await client.delete(f"/v1/documents/{doc_id}")
    assert deleted.status_code == 204

    freed = await client.delete(f"/v1/folders/{folder['id']}")
    assert freed.status_code == 204


# Review fixes: lowered name length bound, move body contract, folder_id privacy


async def test_folder_name_lower_expansion_rejected(client, session_factory):
    # "İ".lower() expands to two code points, so 200 chars can exceed the
    # name_lower String(200) column and 500 on Postgres without this guard.
    await make_user(session_factory, "exp1")
    await auth_client(client, "exp1")

    expanding = "İ" * 200
    assert (
        await client.post("/v1/folders", json={"name": expanding, "classification": 1})
    ).status_code == 422

    folder = await create_folder(client, name="Safe")
    assert (
        await client.patch(f"/v1/folders/{folder['id']}", json={"name": expanding})
    ).status_code == 422


async def test_move_document_empty_body_422(client, session_factory):
    await make_user(session_factory, "mv1")
    await auth_client(client, "mv1")
    up = await upload_doc(client)
    doc_id = up.json()["id"]

    # folder_id is required on PATCH: {} is 422, explicit null unfiles.
    assert (await client.patch(f"/v1/documents/{doc_id}", json={})).status_code == 422


async def test_folder_id_hidden_from_non_owner(client, session_factory):
    await make_user(session_factory, "ownA", clearance=ClassificationLevel.TOP_SECRET)
    await make_user(session_factory, "ownB", clearance=ClassificationLevel.TOP_SECRET)
    a = await new_client()
    b = await new_client()
    await auth_client(a, "ownA")
    await auth_client(b, "ownB")

    folder = await create_folder(a, classification=1)
    up = await upload_doc(a, title="Filed", folder_id=folder["id"])
    assert up.status_code == 201
    doc_id = up.json()["id"]
    assert up.json()["folder_id"] == folder["id"]

    # Owner sees the folder id; any other cleared reader sees null.
    meta_a = await a.get(f"/v1/documents/{doc_id}")
    assert meta_a.json()["folder_id"] == folder["id"]
    meta_b = await b.get(f"/v1/documents/{doc_id}")
    assert meta_b.status_code == 200
    assert meta_b.json()["folder_id"] is None

    # Search results follow the same rule.
    search_b = await b.get("/v1/documents/search", params={"q": "Filed"})
    assert search_b.status_code == 200
    hits = [d for d in search_b.json()["documents"] if d["id"] == doc_id]
    assert hits and hits[0]["folder_id"] is None

    await a.aclose()
    await b.aclose()
