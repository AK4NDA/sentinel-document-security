# 0016 rationale: vault browse and discovery

The decision record for [index.md](index.md): context, options, and reasoning. `/develop` does not need this file.

## Context

The vault pivot reframes the product: every `user` role account is a vault user, and the vault is the set of documents that user may see. Today the only list surfaces are `GET /v1/documents` (own uploads only) and `GET /v1/shares/mine` (documents shared to the caller). A user cannot see the documents other cleared users own, even though the read policy already permits fetching them directly: `_readable_document` admits any `user` role read where `actor.clearance >= version.classification` or an active `document_shares` row exists, with no ownership requirement. Search (`GET /v1/documents/search`) already scans every document at or below the caller's clearance across all owners, but silently misses share admitted documents above clearance, so the readable set is not consistently reachable today.

Without a browse surface the vault is undiscoverable: users must already know a document id or title to reach content the policy grants them. The scope row asks for a single browse surface that unions owned, cleared, and shared documents without ever revealing a document above the caller's clearance, with every browse and denied access attempt audited. Per document filtering inside a listing is not separately audited, matching the `document.list` and `document.search` precedent; the browse call itself is the audited event.

## Options considered

### Option 1: Extend `GET /v1/documents` to return the readable set

Change the existing list endpoint to union owned, cleared, and shared documents, keeping one list route for everything.

**Pros**:
- Fewest routes; one list surface total.

**Cons**:
- Breaks the meaning of the endpoint every client and test already relies on as "my uploads"; owned listing, folder filters, and vault browsing have different semantics and would fight inside one response shape.

### Option 2: Scope parameter on the existing route

Keep `GET /v1/documents` and add `?scope=vault` that switches it to the readable set.

**Pros**:
- No new path; reuses the route and its auth wiring.

**Cons**:
- One route returning two different result shapes and semantics depending on a flag is harder to document, version, and test; filter parameters would also diverge per scope.

### Option 3: Dedicated `GET /v1/vault` endpoint plus search unification (chosen)

A new router and service own the vault read model: one SQL query computing the readable set with filters and pagination, richer row fields for vault context, and its own audited action name. Search candidates are widened to include active shares so both discovery surfaces agree.

**Pros**:
- Non breaking; `GET /v1/documents` keeps its own list contract; vault semantics (filters, pagination, owner names, access basis) get a clean home; audit action names stay precise.
- Browse and search provably cover the same readable set, closing the share gap in one pass.

**Cons**:
- One more endpoint to maintain; the readable set rule now lives in two places (browse query and `_readable_document`) that must stay aligned.

## Rationale

The dedicated endpoint won because the three candidate surfaces have genuinely different contracts: the own list is unpaginated and owner scoped, shares/mine answers a different question, and the vault needs pagination, cross owner fields, and its own audit action. Folding the vault into `GET /v1/documents` would have broken every existing caller for no gain, and a scope flag would have made one route mean two things. The readable set rule was not re-invented: browse reuses exactly what `_readable_document` already enforces, so the list can never show something a direct read would deny. Widening search in the same pass was chosen over leaving the gap because a vault where documents are browsable and readable but unsearchable is a discoverability hole the pivot exists to close; the share arm is a small `OR EXISTS` on the candidate query and keeps both surfaces on one rule.
