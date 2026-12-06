# Part 2: Security Review of PR #1842 ("Share links v2")

**Reviewer:** Security Engineering  
**Decision:** **Block (Request Changes)**

---

## 1. Triage of SecBot Automated Findings

| # | SecBot Finding | Decision | Recommended Severity | One-Line Reason |
| :--- | :--- | :--- | :--- | :--- |
| 1 | SQL injection in `ShareLinkViewSet.search` | **Confirm** | **High** | `q` is f-string interpolated directly into `cur.execute(...)`, allowing any authenticated user to dump arbitrary database tables across organisations. |
| 2 | Hardcoded `SECRET_KEY` in `settings/prod.py` | **Reject** | — | False positive: `SECRET_KEY = env("DJANGO_SECRET_KEY")` reads from the environment (injected from Secrets Manager), not a hardcoded literal. |
| 3 | SSRF in `import_artwork` | **Confirm & Re-rate** | **High** | No URL scheme, private-IP, or redirect validation, and returning `resp.text[:500]` on non-image responses turns it into a non-blind SSRF (e.g., ECS task metadata `169.254.170.2`). |
| 4 | Open redirect in `open_share` | **Reject** | — | False positive for open redirect: `presign_get(track.s3_key, ...)` generates a server-controlled S3 URL, not a user-chosen domain (the real bug is the missed Track IDOR). |
| 5 | TLS verification disabled in `requests.get` | **Reject** | — | False positive: `requests.get(request.data["url"], timeout=10)` uses `verify=True` by default; `verify=False` is not set. |
| 6 | Long-lived presigned URLs (7 days) | **Confirm** | **Low** | A 7-day S3 presigned URL remains valid even after `link.revoked = True` is set; short-lived URLs (5–15 min) preserve revocation. |
| 7 | Unauthenticated `open_share` (`AllowAny`) | **Confirm (Info)** | **Info** | Intentional by design so external recipients can open public share links via a signed token, though it amplifies the missed Track IDOR to unauthenticated users. |

---

## 2. Findings Missed by SecBot

1. **Cross-Tenant IDOR in `open_share` (Unauthenticated Arbitrary Track Download) — Critical**
   - *Where:* [`shares/views.py`](shares/views.py) (`Track.objects.get(pk=request.GET["track"])`).
   - *Exploit scenario:* An attacker obtains *any* valid, non-revoked share token (even from their own test org) and calls `GET /s/<valid_token>?track=<id>`, enumerating track PKs to receive 7-day presigned S3 URLs for every customer's unreleased master audio in `trackhouse-prod-assets` without authentication.

2. **Missing Tenant Isolation in `ShareLinkViewSet` — Critical**
   - *Where:* [`shares/views.py`](shares/views.py) (`queryset = ShareLink.objects.all()`).
   - *Exploit scenario:* Any authenticated user in Org B calls `GET /sharelinks/<orgA_link_id>/url/` to mint a working share token for Org A's playlist, `PATCH /sharelinks/<orgA_link_id>/` to flip `allow_download=True` or `revoked=False`, or `GET /sharelinks/` to enumerate other tenants' share links.

3. **Mass Assignment & Cross-Tenant `org` / `playlist` Spoofing — High**
   - *Where:* [`shares/serializers.py`](shares/serializers.py) (`fields = "__all__"`) and [`shares/views.py`](shares/views.py) (`perform_create` only sets `created_by`).
   - *Exploit scenario:* An authenticated attacker sends `POST /sharelinks/` with `{"org": 8812, "playlist": <victim_playlist_id>, "allow_download": true}` to create a share link for Northbridge Records' private playlist, then calls `/url/` and `open_share` to download their tracks.

4. **Unsalted, Non-Expiring `signing` Tokens & Shared Key Blast Radius — Medium**
   - *Where:* [`shares/views.py`](shares/views.py) (`signing.dumps`/`loads` without `salt` or `max_age`) and `settings/prod.py`.
   - *Exploit scenario:* Any leaked share token remains valid indefinitely until manually revoked, any cross-feature `signing.dumps` payload with `share_id` is interchangeable, and rotating `DJANGO_SECRET_KEY` breaks all customer share links.

5. **Unbounded Download & Redirect-Based SSRF Bypass in `import_artwork` — Medium**
   - *Where:* [`shares/views.py`](shares/views.py) (`requests.get(request.data["url"], timeout=10)`).
   - *Exploit scenario:* An authenticated attacker supplies a URL returning a `302` redirect to `http://169.254.170.2/v2/credentials/...` (bypassing naive host checks) to leak ECS task IAM credentials via `resp.text[:500]`, or points to a multi-GB stream to OOM-crash the Fargate task. *(Unhandled `DoesNotExist`/`KeyError` exceptions also return 500s.)*

---

## 3. Merge Decision & Prioritisation

**Decision: Block (Request Changes).**

### Must Fix Before Merge (Blocking)

- **Track-to-playlist/org check in `open_share` (Critical)** — implemented in [`shares/views.py`](shares/views.py).
- **Tenant scoping in `ShareLinkViewSet` (Critical)** — implemented in [`shares/views.py`](shares/views.py).
- **Mass assignment & `playlist` ownership in `ShareLinkSerializer` / `perform_create` (High)** — implemented in [`shares/serializers.py`](shares/serializers.py) and [`shares/views.py`](shares/views.py).
- **SQL injection in `ShareLinkViewSet.search` (High)** — replaced with Django ORM in [`shares/views.py`](shares/views.py).
- **Non-blind SSRF & OOM DoS in `import_artwork` (High)** — validate scheme + public-IP-only DNS, disable/re-validate redirects, remove `resp.text[:500]` reflection, and cap response size.

### Can Wait Until Follow-Up PRs (Non-Blocking)

- **Reduce presigned S3 URL TTL (Low):** Lower `allow_download` URLs from 7 days to 5–15 minutes so `revoked=True` takes effect promptly.
- **Add `expires_at` / decouple tokens & sessions from `DJANGO_SECRET_KEY` (Medium):** Move share tokens to opaque DB tokens and Django sessions to DB/Redis.
- **Verify image bytes with Pillow & async fetch (Low):** Validate decoded image bytes beyond `Content-Type` headers.

---

## 4. Code Fixes & Tests

See the accompanying files in this bundle:

- [`shares/serializers.py`](shares/serializers.py) - Explicit fields, read-only ownership fields, and `validate_playlist` org check.

- [`shares/views.py`](shares/views.py) - Tenant-scoped `get_queryset()`, `perform_create()` org binding, ORM-based `search`, `SHARE_TOKEN_SALT`, and `open_share` track-to-org/playlist verification (plus SSRF hardening pseudocode for `import_artwork`).

- [`shares/tests.py`](shares/tests.py) — `ShareLinkSecurityTests` regression tests verifying cross-tenant isolation in both `open_share` and `ShareLinkViewSet`.

---

## 5. Stopping This Class of Bug

To make cross-tenant authorisation, injection, and SSRF bugs far less likely to reoccur, we should shift security into **safe-by-default framework primitives backed by CI guardrails**: introduce a shared `TenantScopedModelViewSet` base class that automatically filters `get_queryset()` and sets `org` in `perform_create` (eliminating `Model.objects.all()` in tenant-owned endpoints), ban `fields = "__all__"` in DRF serializers via code review and Semgrep rules, and add custom Semgrep/CI checks that flag raw SQL interpolation, outbound `requests.*` calls outside a central SSRF-safe HTTP helper, and any `@permission_classes([AllowAny])` view missing an explicit cross-tenant test. Pairing those automated checks with a lightweight PR security checklist, requiring at least one negative cross-tenant test for every new endpoint, ensures engineers don't rely on automated scanners like SecBot to catch business-logic and authorisation flaws.
