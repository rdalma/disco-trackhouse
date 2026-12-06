# Part 1A: Live Incident Response

**Incident:** Weekend AWS OIDC & Django Session Compromise  
**As of:** Monday 16 November 2026, 11:00 AEDT (`00:00 UTC`)  

## 1. Is It Still Happening? Could the Attacker Still Have Access?

**Yes — the attacker almost certainly still has active access across multiple paths**, even though Saturday's CloudTrail session ended at `15:11:55 UTC` and IAM user creation (`svc-backup`) failed:

1. **AWS OIDC trust (`repo:*`) is still open:** `infra/iam/github_deploy.tf` allows any GitHub repository to assume `gha-deploy`. `repo:jx-builds/ci-sandbox` (or any other attacker repo) can re-assume `gha-deploy` at any time. **Rotating static AWS keys (Pack A6) will not stop this.**

2. **Stolen `DJANGO_SECRET_KEY` enables session & token forgery:** Retrieved at `Sat 13:05:30 UTC`. Because Django uses `signed_cookies` and `django.core.signing` for share links, the attacker forged a `user_id=1` (`staff=1, superuser=1`) session from `203.0.113.77` on `Sun 19:10–19:13 UTC` with no login event.

3. **Backdoor staff user in RDS:** `support-tmp@proton.me` (`is_staff=true`) was created on `Sun 19:13:30 UTC` and persists even after `DJANGO_SECRET_KEY` rotation.

4. **Stolen RDS & Stripe keys:** `prod/rds/app` and `prod/stripe/api-key` were read on Saturday; Stripe is usable externally until revoked.

5. **Unconfirmed:** Whether `trackhouse-api:213` (`ghcr.io/jx-builds/tools:latest`) was ever run outside the `gha-deploy` excerpt, or whether `:214` (Trackhouse ECR `a91f3c2`) was tampered with via `ecr:*`.

## 2. The Next 2 Hours: Containment Sequence

*(Order matters: close the OIDC entry point before rotating secrets, or the attacker can re-read the new secrets.)*

1. **0–15 min — Lock down `gha-deploy` OIDC trust (`Platform Eng` + `Security Eng`):** Replace `values = ["repo:*"]` in `infra/iam/github_deploy.tf` with `repo:trackhouse/platform:ref:refs/heads/main` and apply. Block `203.0.113.77` at WAF/ALB if present. *Side effects:* Non-allowlisted `trackhouse/*` workflows fail deploys until added; no customer downtime.

2. **15–30 min — Remove backdoor user & audit admins (`Backend Eng` + `Security Eng`):** Disable/delete `support-tmp@proton.me` (`is_active=False`, revoke tokens) and audit `user_id=1` and all staff/superuser accounts since `Sat 13:00 UTC`. *Side effects:* None to legitimate users.

3. **30–45 min — Rotate `prod/django/secret-key` & bounce ECS (`Backend Eng` + `Platform Eng`):** Rotate `DJANGO_SECRET_KEY` in Secrets Manager (do **not** use `SECRET_KEY_FALLBACKS`) and force-redeploy `trackhouse-api`. *Side effects (High):* **All users are signed out** (`signed_cookies`) and **all existing signed share links break**; customers must log back in and regenerate share links.

4. **45–60 min — Rotate `prod/stripe/api-key` & `prod/rds/app` (`Backend Eng` + `Platform/Finance`):** Stage new Stripe and RDS credentials, redeploy `trackhouse-api`, then revoke old keys; audit Stripe and RDS logs. *Side effects:* Brief billing/DB errors if old credentials are revoked before ECS rollout completes.

5. **60–90 min — Verify ECS/ECR/S3 & fix GuardDuty routing (`Platform Eng` + `Security Eng`):** Confirm no `:213` tasks are running, deregister `:213`, verify `:214` (`a91f3c2`) against `trackhouse/platform` git/ECR logs, check `trackhouse-prod-static`/`transcodes` for tampering, and re-route `security-alerts@trackhouse.example` to an active channel. *Side effects:* None unless `:214` requires rebuild.

6. **90–120 min — Preserve logs & escalate 72h notifications (`Security Eng` + `CEO/Legal`):** Snapshot CloudTrail, Django, RDS, and Stripe logs; confirm exact exfiltrated keys under `orgs/8812/` and `orgs/1207/`.

## 3. Leadership Update (CEO — 141 words)

> Morning,
> 
> We've confirmed a production security incident that started Saturday afternoon. An external GitHub repository exploited an overly broad AWS deploy permission, pulled our production secrets (Django, database, and Stripe), and downloaded 61.2 GB of audio files (2,318 tracks) belonging to Northbridge Records and Saltwater Music. On Sunday night, the attacker used the stolen Django key to forge an admin session, export Northbridge's user list, and create a backdoor staff account.
> 
> We're containing this now: locking down the AWS deploy role, removing the backdoor account, and rotating all production secrets. Rotating the Django key will sign out active users and invalidate existing share links, which we'll need to communicate to customers.
> 
> One urgent flag: Northbridge's contract requires breach notification within 72 hours, and roughly 34.5 hours have already passed since Saturday's alert. Let's loop in legal counsel immediately to prepare notifications.

## 4. Notification Plan & Legal/Contractual Obligations
- **CEO & Legal Counsel (Immediate):** Align on 72-hour clocks, cyber insurance notice, and communications around Northbridge's unreleased album masters.
- **Northbridge Records (`org 8812`) — By `Tue 17 Nov 13:37 UTC` (`Wed 00:37 AEDT`) at the latest:** Confirmed exfiltration of **1,904** audio objects + **1.28 MB** user CSV export. Contract requires **72-hour** breach notice; ~34.5h have elapsed since Saturday's GuardDuty alert (treat Saturday as the conservative start of the clock).
- **Saltwater Music (`org 1207`) — Promptly (target 48–72h):** Confirmed exfiltration of **414** audio objects (standard terms).
- **All Active Customers (Service Notice) — At `DJANGO_SECRET_KEY` rotation:** Advise users to sign back in and reissue active share links.
- **Regulatory & Compliance Flags:** **Australian Privacy Act NDB Scheme (OAIC)** for exposed user PII in the CSV export; **GDPR / UK GDPR (72-hour DPA clock)** if any affected users are in the EU/UK; **SOC 2 Type II** evidence preservation; and **unconfirmed RDS scope** (notifications may expand if `prod/rds/app` accessed other orgs).

## 5. Slack Reply to On-Call Engineer (Pack A6)

> Thanks for flagging this over the weekend, hold off on rotating static keys or re-running the deploy pipeline for a moment, though, as the AI summary missed a few critical things in CloudTrail:
> 
> - **How they got in:** They didn't use static `AWS_ACCESS_KEY_ID` keys. `gha-deploy` uses OIDC and its trust policy is currently `repo:*`, so an external repo (`jx-builds/ci-sandbox`) assumed the role directly.
> - **Customer data was exposed:** Aside from `trackhouse-prod-static`, they pulled **61.2 GB (2,318 files)** from `trackhouse-prod-assets` (Northbridge Records and Saltwater Music) and read our `prod/django/secret-key`, `prod/rds/app`, and `prod/stripe/api-key` secrets.
> - **There is active persistence:** They used the stolen Django key last night to forge an admin session, export Northbridge's users, and create a backdoor staff account (`support-tmp@proton.me`).
> 
> We're declaring an incident now, can you jump in `#inc-weekend-s3` (or a quick huddle) so we can lock down the `gha-deploy` OIDC trust policy first, then remove the backdoor user and rotate our prod secrets in order?

