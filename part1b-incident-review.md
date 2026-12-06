# Part 1B: Blameless Incident Review — Weekend AWS OIDC & Django Session Compromise

**Date:** 14–16 November 2026 | **Severity:** Critical (Customer Data Exfiltration & Admin Compromise) | **Status:** Contained (Verification Ongoing)

## Summary & Customer Impact

On Saturday `14 Nov 2026`, an external GitHub repository (`jx-builds/ci-sandbox`) exploited an overly permissive AWS IAM OIDC trust policy (`repo:*`) to assume Trackhouse's `gha-deploy` role. The attacker retrieved production secrets (`prod/django/secret-key`, `prod/rds/app`, `prod/stripe/api-key`), exfiltrated **61.2 GB (2,318 objects)** of customer audio from `trackhouse-prod-assets` belonging to **Northbridge Records** (`org 8812`, 1,904 keys including unreleased album masters) and **Saltwater Music** (`org 1207`, 414 keys), and registered a rogue ECS task definition (`trackhouse-api:213`).

On Sunday `15 Nov`, the attacker used the stolen `DJANGO_SECRET_KEY` to forge a superuser session (`user_id=1`), export a **1.28 MB** user list for Northbridge Records, and create a backdoor staff account (`support-tmp@proton.me`). Containment on Monday `16 Nov` closed the OIDC trust gap, removed the backdoor user, and rotated production secrets—which signed out all active customers and invalidated existing signed share links.

## High Level Timeline

![Timeline](diagrams/incident-timeline.svg)

## Incident TImeline

| Time (UTC)                     | Time (AEDT)             | Event                                                                                                                                                                                           |
| :----------------------------- | :---------------------- | :---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `Sat 14 Nov 13:02:11`          | `Sun 00:02:11`          | `repo:jx-builds/ci-sandbox:ref:refs/heads/main` (`20.42.71.18`) assumes `gha-deploy` via OIDC.                                                                                                  |
| `Sat 14 Nov 13:04:12`          | `Sun 00:04:12`          | `secretsmanager:ListSecrets` fails (`AccessDenied`).                                                                                                                                            |
| `Sat 14 Nov 13:05:30–33`       | `Sun 00:05:30–33`       | `GetSecretValue` succeeds for `prod/django/secret-key`, `prod/rds/app`, and `prod/stripe/api-key`.                                                                                              |
| `Sat 14 Nov 13:09:02–12:15`    | `Sun 00:09:02–12:15`    | `ListObjectsV2` on `trackhouse-prod-static` and `trackhouse-prod-assets` (×41).                                                                                                                 |
| `Sat 14 Nov 13:14:03–14:51:47` | `Sun 00:14:03–01:51:47` | `GetObject` ×2,318 (`61.2 GB`) from `trackhouse-prod-assets`: `1,904` keys (`orgs/8812/`) and `414` keys (`orgs/1207/`). Role re-assumed at `14:01:08` (`20.42.71.53`).                         |
| `Sat 14 Nov 13:37`             | `Sun 00:37`             | GuardDuty emails `Exfiltration:S3/AnomalousBehavior` (Medium) to unowned `security-alerts@trackhouse.example`.                                                                                  |
| `Sat 14 Nov 14:53:20–41`       | `Sun 01:53:20–41`       | `iam:CreateUser` and `iam:CreateAccessKey` for `svc-backup` fail (`AccessDenied`).                                                                                                              |
| `Sat 14 Nov 15:00:22–11:55`    | `Sun 02:00:22–11:55`    | Role re-assumed (`20.42.71.90`); `ecs:RegisterTaskDefinition` creates `trackhouse-api:213` (`ghcr.io/jx-builds/tools:latest`). Last CloudTrail event from `jx-builds/ci-sandbox` at `15:11:55`. |
| `Sat 14 Nov 21:12`             | `Sun 08:12`             | On-call engineer shares AI summary of GuardDuty email in Slack, misidentifying static AWS keys and concluding no customer data was exposed.                                                     |
| `Sun 15 Nov 19:10:02–13:30`    | `Mon 06:10:02–13:30`    | Forged `user_id=1` signed cookie from `203.0.113.77` accesses `/api/v2/me`, `/admin/`, exports `org=8812` users CSV (`1.28 MB`), and creates `support-tmp@proton.me` (`is_staff=true`).         |
| `Sun 15 Nov 22:40:13–41:44`    | `Mon 09:40:13–41:44`    | Legitimate `repo:trackhouse/platform:ref:refs/heads/main` (`4.175.33.9`) registers `trackhouse-api:214` (Trackhouse ECR `a91f3c2`) and updates `trackhouse-api` to `:214`.                      |
| `Mon 16 Nov 00:00–02:00`       | `Mon 11:00–13:00`       | Security engineer declares incident, locks `gha-deploy` OIDC trust, removes `support-tmp@proton.me`, rotates secrets, verifies ECS/ECR/S3, and initiates 72-hour notifications.                 |
|                                |                         |                                                                                                                                                                                                 |
## Root Causes & Contributing Factors

- **Wildcard OIDC Trust (`repo:*`):** `infra/iam/github_deploy.tf` left `token.actions.githubusercontent.com:sub` set to `repo:*` with an unresolved `# TODO(platform)`, allowing any GitHub repository worldwide to assume `gha-deploy`.

- **Over-Privileged Deploy Role:** `gha-deploy` could read all `prod/*` Secrets Manager secrets, read/write all `trackhouse-prod-*` S3 buckets (including customer audio in `prod-assets`), and run `ecr:*`.

- **Alert Ownership & Triage Gap:** GuardDuty findings went to an unowned Google Group (`security-alerts@trackhouse.example`). Without a triage runbook or CloudTrail check, the AI-assisted summary missed OIDC, Secrets Manager, and `prod-assets` exfiltration.

- **Stateless Signing Blast Radius:** Using `signed_cookies` and `SECRET_KEY`-signed share tokens meant stealing `DJANGO_SECRET_KEY` enabled offline admin session forgery and forced a customer-disrupting rotation.

## What Went Well

- **Partial Least-Privilege Guardrails:** `secretsmanager:ListSecrets` and `iam:CreateUser` / `iam:CreateAccessKey` were denied, blocking broad secret discovery and IAM user persistence.

- **Forensic Visibility:** S3 data events on `trackhouse-prod-assets` and Django request logs clearly captured the exfiltrated orgs, object counts, and backdoor user creation.

- **Monday Escalation:** An engineer forwarded the unactioned Saturday GuardDuty email immediately on Monday morning.

## Unconfirmed Items (Requires Follow-Up)

- **ECS `:213` & ECR `:214` Integrity:** Confirm whether `trackhouse-api:213` was ever launched by another principal, and verify ECR tag `a91f3c2` against `trackhouse/platform` git history (given `gha-deploy` had `ecr:*`).

- **RDS & Stripe Secret Usage:** Audit RDS connection/query logs and Stripe API logs to determine whether `prod/rds/app` or `prod/stripe/api-key` were used externally or against other organisations beyond `8812` and `1207`.

- **Other S3 Buckets:** S3 data events were not enabled on `trackhouse-prod-static` or `trackhouse-prod-transcodes`, so unauthorised `PutObject`/`DeleteObject` activity there is unconfirmed.

- **Admin Audit:** Confirm no other staff/superuser accounts, API tokens, or permission changes were created via `user_id=1` after `Sun 19:13:30 UTC`.

## Action Items

1. **Tighten OIDC & Split CI/CD Roles (Platform, Immediate):** Enforce `repo:trackhouse/<repo>:ref:refs/heads/main` on `gha-deploy`, remove `trackhouse-prod-assets` access from frontend deploy roles, and scope Secrets Manager/ECR permissions to exact ARNs.

2. **Fix Alert Routing & Triage Runbook (Security, Immediate):** Route GuardDuty and high-severity CloudTrail alerts to an active Slack/PagerDuty channel with a mandatory CloudTrail verification checklist before closing findings.

3. **Harden Sessions & Share Links (Backend, Short-Term):** Move Django sessions to server-side storage (e.g., Redis/DB) for revocability, enforce MFA/IP restrictions on `/admin/`, and migrate share links to revocable database-backed tokens.

4. **Expand Telemetry (Platform, Short-Term):** Enable S3 data event logging on `trackhouse-prod-static` and `trackhouse-prod-transcodes`, and forward Django/RDS/CloudTrail logs to centralised alerting.
