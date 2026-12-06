# DISCO Engineering Assessment: Senior Security Engineer

## Introduction

Welcome to DISCO's technical assessment for Senior Security Engineer. You'll spend up to 4 hours as a security engineer at **Trackhouse**, a fictional music SaaS company, working through a real Monday: an incident that came in over the weekend, a pull request to review, and the incident review.

**At the end of this assessment, please email your submission as a GitHub repo link to `hr@disco.ac` and cc your interviewers.**

---

## Ground rules

1. Spend no more than 4 hours. The work is sized so you will have to make choices; incomplete work is fine if you say what you would do next.
2. This is an open book challenge. Use any documentation, tools and AI assistants you like. We are hiring for good judgment, problem solving and judicious use of AI.
3. Some material you are given was written by people or tools who were in a hurry. Treat nothing as true just because it is in the pack.
4. Everything is fictional. Where a fact you need is missing, state your assumption and move on.

---

## Trackhouse at a glance

- Music collaboration SaaS: customers upload tracks, organise them into playlists, and send private share links to their clients.
- Some enterprise customers' contracts require breach notification within 72 hours.
- About 20 engineers, no prior dedicated security person. SOC 2 Type II, audited annually. Based in Australia, customers worldwide.
- Stack: Django + Django REST Framework API on Postgres (RDS).
- AWS, single production account `111122223333`. The API runs on ECS Fargate as the service `trackhouse-api`.
- S3 buckets: `trackhouse-prod-assets` (customer audio, keys prefixed `orgs/<org_id>/`), `trackhouse-prod-static` (built frontend bundle), `trackhouse-prod-transcodes` (HLS segments).
- Secrets in AWS Secrets Manager under `prod/*`, injected into ECS tasks at start-up.
- CI/CD: GitHub Actions in the `trackhouse` GitHub org, deploying via OIDC into the IAM role `gha-deploy`. Infrastructure is Terraform.
- Django uses `SESSION_ENGINE = "django.contrib.sessions.backends.signed_cookies"`. Share links are tokens signed with Django's `signing` module.
- GuardDuty is enabled; its findings are emailed to `security-alerts@trackhouse.example`, a Google group nobody has owned since a staff member left.

---

## Scenario materials

It is **Monday 16 November 2026, 11:00 AEDT (00:00 UTC)**, your first day. An engineer forwards you a GuardDuty email from Saturday that nobody actioned, plus what they have gathered so far.

### Pack A1: GuardDuty email (Sat 14 Nov, 13:37 UTC)

```text
Exfiltration:S3/AnomalousBehavior, severity 5.0 (Medium). Principal
arn:aws:sts::111122223333:assumed-role/gha-deploy/GitHubActions invoked
an unusual number of GetObject calls against trackhouse-prod-assets.
```

### Pack A2: CloudTrail excerpt (filtered to role `gha-deploy`, 14 to 16 Nov)

S3 data events are logged for `trackhouse-prod-assets` only. Repeated calls are condensed into one row.

| Time (UTC) | Event | Identity / subject | Source IP | Target | Result |
| :--- | :--- | :--- | :--- | :--- | :--- |
| Sat 13:02:11 | `sts:AssumeRoleWithWebIdentity` | `repo:jx-builds/ci-sandbox:ref:refs/heads/main` | `20.42.71.18` | role `gha-deploy` | Success |
| Sat 13:02:40 | `sts:GetCallerIdentity` | `gha-deploy/GitHubActions` | `20.42.71.18` | | Success |
| Sat 13:04:12 | `secretsmanager:ListSecrets` | `gha-deploy/GitHubActions` | `20.42.71.18` | | AccessDenied |
| Sat 13:05:30 | `secretsmanager:GetSecretValue` | `gha-deploy/GitHubActions` | `20.42.71.18` | `prod/django/secret-key` | Success |
| Sat 13:05:31 | `secretsmanager:GetSecretValue` | `gha-deploy/GitHubActions` | `20.42.71.18` | `prod/rds/app` | Success |
| Sat 13:05:33 | `secretsmanager:GetSecretValue` | `gha-deploy/GitHubActions` | `20.42.71.18` | `prod/stripe/api-key` | Success |
| Sat 13:09:02 | `s3:ListObjectsV2` | `gha-deploy/GitHubActions` | `20.42.71.18` | `trackhouse-prod-static` | Success |
| Sat 13:09:40 to 13:12:15 | `s3:ListObjectsV2` ×41 | `gha-deploy/GitHubActions` | `20.42.71.18` | `trackhouse-prod-assets` | Success |
| Sat 13:14:03 to 14:51:47 | `s3:GetObject` ×2,318 (61.2 GB) | `gha-deploy/GitHubActions` | `20.42.71.18`, `20.42.71.53` | `trackhouse-prod-assets`: 1,904 keys under `orgs/8812/`, 414 under `orgs/1207/` | Success |
| Sat 14:01:08 | `sts:AssumeRoleWithWebIdentity` | `repo:jx-builds/ci-sandbox:ref:refs/heads/main` | `20.42.71.53` | role `gha-deploy` | Success |
| Sat 14:53:20 | `iam:CreateUser` | `gha-deploy/GitHubActions` | `20.42.71.53` | user `svc-backup` | AccessDenied |
| Sat 14:53:41 | `iam:CreateAccessKey` | `gha-deploy/GitHubActions` | `20.42.71.53` | user `svc-backup` | AccessDenied |
| Sat 15:00:22 | `sts:AssumeRoleWithWebIdentity` | `repo:jx-builds/ci-sandbox:ref:refs/heads/main` | `20.42.71.90` | role `gha-deploy` | Success |
| Sat 15:02:09 | `ecs:RegisterTaskDefinition` | `gha-deploy/GitHubActions` | `20.42.71.90` | `trackhouse-api:213`, image `ghcr.io/jx-builds/tools:latest` | Success |
| Sat 15:11:55 | *(last event from this subject)* | | | | |
| Sun 22:40:13 | `sts:AssumeRoleWithWebIdentity` | `repo:trackhouse/platform:ref:refs/heads/main` | `4.175.33.9` | role `gha-deploy` | Success |
| Sun 22:41:30 | `ecs:RegisterTaskDefinition` | `gha-deploy/GitHubActions` | `4.175.33.9` | `trackhouse-api:214`, image from Trackhouse ECR, tag `a91f3c2` | Success |
| Sun 22:41:44 | `ecs:UpdateService` | `gha-deploy/GitHubActions` | `4.175.33.9` | `trackhouse-api` → `:214` | Success |

### Pack A3: Terraform for the deploy role (`infra/iam/github_deploy.tf`)

```hcl
data "aws_iam_policy_document" "gha_deploy_trust" {
  statement {
    actions = ["sts:AssumeRoleWithWebIdentity"]
    principals {
      type        = "Federated"
      identifiers = [aws_iam_openid_connect_provider.github.arn]
    }
    condition {
      test     = "StringEquals"
      variable = "token.actions.githubusercontent.com:aud"
      values   = ["sts.amazonaws.com"]
    }
    # TODO(platform): tighten to our org once the monorepo migration lands
    condition {
      test     = "StringLike"
      variable = "token.actions.githubusercontent.com:sub"
      values   = ["repo:*"]
    }
  }
}

resource "aws_iam_role" "gha_deploy" {
  name                 = "gha-deploy"
  assume_role_policy   = data.aws_iam_policy_document.gha_deploy_trust.json
  max_session_duration = 3600
}

resource "aws_iam_role_policy" "gha_deploy" {
  role = aws_iam_role.gha_deploy.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Allow"
        Action   = ["ecr:*", "ecs:RegisterTaskDefinition", "ecs:UpdateService", "ecs:DescribeServices", "iam:PassRole"]
        Resource = "*"
      },
      {
        # deploy uploads the frontend bundle
        Effect   = "Allow"
        Action   = ["s3:GetObject", "s3:PutObject", "s3:ListBucket"]
        Resource = ["arn:aws:s3:::trackhouse-prod-*", "arn:aws:s3:::trackhouse-prod-*/*"]
      },
      {
        # migrations step needs DB creds
        Effect   = "Allow"
        Action   = ["secretsmanager:GetSecretValue"]
        Resource = "arn:aws:secretsmanager:ap-southeast-2:111122223333:secret:prod/*"
      }
    ]
  })
}
```

### Pack A4: Django request log excerpt (`trackhouse-api`, Sun 15 Nov)

The last interactive login for user 1 was on 2 September 2026 from the office IP `198.51.100.20`. No login event appears before these requests.

```log
2026-11-15T19:10:02Z ip=203.0.113.77 user_id=1 staff=1 superuser=1 GET /api/v2/me 200
2026-11-15T19:10:31Z ip=203.0.113.77 user_id=1 staff=1 superuser=1 GET /admin/ 200
2026-11-15T19:11:05Z ip=203.0.113.77 user_id=1 staff=1 superuser=1 GET /api/v2/admin/orgs/?search=north 200
2026-11-15T19:12:47Z ip=203.0.113.77 user_id=1 staff=1 superuser=1 GET /api/v2/admin/users/export.csv?org=8812 200 bytes=1284551
2026-11-15T19:13:30Z ip=203.0.113.77 user_id=1 staff=1 superuser=1 POST /api/v2/admin/users/ 201 created_user=support-tmp@proton.me is_staff=true
```

### Pack A5: Customer lookup

| `org_id` | Customer | Notes |
| :--- | :--- | :--- |
| `8812` | Northbridge Records (major label) | Contract requires notice of a security incident affecting their data within 72 hours. Stores unreleased album masters. |
| `1207` | Saltwater Music (independent publisher) | Standard terms. |

### Pack A6: Slack message from the on-call engineer (Sun 15 Nov, 08:12 AEDT)

> Ran the GuardDuty email through an AI assistant, here's the summary 👇 Looks like the GitHub Actions AWS access keys (`AWS_ACCESS_KEY_ID` / `AWS_SECRET_ACCESS_KEY`) were leaked from our repo secrets. Activity was limited to listing buckets and reading from the static bundle bucket, which is public anyway, so no customer data was exposed. The attacker tried to create an IAM user but was blocked, so there is no persistence. GuardDuty rates this Medium and S3 anomaly findings are often false positives from batch jobs. **Recommended:** rotate the GitHub Actions access keys and re-run the deploy pipeline. No customer notification needed.
>
> Will do the rotation Monday unless anyone objects.

---

### Pack B1: Pull request #1842 "Share links v2"

The PR adds public share links, search, and artwork import. It is approved by one engineer and waiting on security sign-off. Relevant files:

#### `shares/models.py`

```python
# shares/models.py
class ShareLink(models.Model):
    org = models.ForeignKey("orgs.Org", on_delete=models.CASCADE)
    created_by = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.PROTECT)
    playlist = models.ForeignKey("assets.Playlist", on_delete=models.CASCADE)
    title = models.CharField(max_length=200)
    allow_download = models.BooleanField(default=False)
    revoked = models.BooleanField(default=False)
    artwork_key = models.CharField(max_length=500, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)

# assets.models.Track has: org (FK), playlists (M2M to Playlist), s3_key (master in trackhouse-prod-assets)
```

#### `shares/serializers.py`

```python
# shares/serializers.py
from rest_framework import serializers
from .models import ShareLink

class ShareLinkSerializer(serializers.ModelSerializer):
    class Meta:
        model = ShareLink
        fields = "__all__"
```

#### `shares/views.py`

```python
# shares/views.py
import requests
from django.core import signing
from django.db import connection
from django.http import HttpResponseRedirect
from rest_framework import permissions, viewsets
from rest_framework.decorators import action, api_view, permission_classes
from rest_framework.response import Response

from assets.models import Track
from .models import ShareLink
from .serializers import ShareLinkSerializer
from .storage import presign_get, upload_artwork

class ShareLinkViewSet(viewsets.ModelViewSet):
    serializer_class = ShareLinkSerializer
    permission_classes = [permissions.IsAuthenticated]
    queryset = ShareLink.objects.all()

    def perform_create(self, serializer):
        serializer.save(created_by=self.request.user)

    @action(detail=True, methods=["get"])
    def url(self, request, pk=None):
        link = self.get_object()
        token = signing.dumps({"share_id": link.pk})
        return Response({"url": f"https://app.trackhouse.example/s/{token}"})

    @action(detail=False, methods=["get"])
    def search(self, request):
        q = request.query_params.get("q", "")
        with connection.cursor() as cur:
            cur.execute(
                "SELECT id, title FROM shares_sharelink "
                f"WHERE org_id = {request.user.org_id} AND title ILIKE '%%{q}%%'"
            )
            rows = cur.fetchall()
        return Response([{"id": r[0], "title": r[1]} for r in rows])

@api_view(["GET"])
@permission_classes([permissions.AllowAny])
def open_share(request, token):
    """Public endpoint: recipients of a share link stream or download a track."""
    try:
        data = signing.loads(token)
    except signing.BadSignature:
        return Response(status=404)
    link = ShareLink.objects.get(pk=data["share_id"])
    if link.revoked:
        return Response(status=410)
    track = Track.objects.get(pk=request.GET["track"])
    expires = 7 * 24 * 3600 if link.allow_download else 3600
    return HttpResponseRedirect(presign_get(track.s3_key, expires=expires))

@api_view(["POST"])
@permission_classes([permissions.IsAuthenticated])
def import_artwork(request, pk):
    """Let users set share-page artwork from an image URL."""
    link = ShareLink.objects.get(pk=pk, org=request.user.org)
    resp = requests.get(request.data["url"], timeout=10)
    if not resp.headers.get("Content-Type", "").startswith("image/"):
        return Response({"error": f"Not an image: {resp.text[:500]}"}, status=400)
    link.artwork_key = upload_artwork(link, resp.content)
    link.save()
    return Response({"artwork_key": link.artwork_key})
```

#### `trackhouse/settings/prod.py` (excerpt)

```python
# trackhouse/settings/prod.py (excerpt)
SECRET_KEY = env("DJANGO_SECRET_KEY")
SESSION_ENGINE = "django.contrib.sessions.backends.signed_cookies"
DEBUG = env.bool("DEBUG", default=False)
```

### Pack B2: AI scanner comment on PR #1842

> 🤖 **SecBot automated review: 7 findings**
>
> 1. **[HIGH]** SQL injection in `ShareLinkViewSet.search`: user-controlled `q` is interpolated into raw SQL.
> 2. **[HIGH]** Hardcoded secret: `SECRET_KEY` is defined in `settings/prod.py`.
> 3. **[MEDIUM]** Server-side request forgery in `import_artwork`: user-supplied URL fetched server-side.
> 4. **[MEDIUM]** Open redirect in `open_share`: `HttpResponseRedirect` with a user-influenced destination.
> 5. **[LOW]** TLS verification disabled: `requests.get` called without certificate verification.
> 6. **[LOW]** Long-lived presigned URLs: download links valid for 7 days.
> 7. **[INFO]** Unauthenticated endpoint: `open_share` uses `AllowAny`.
>
> No authorisation issues detected. Overall risk: **Medium**.

---

## Tasks

### Part 1: The weekend incident

Using Pack A, tell us about how you would lead the response:

#### A. Live response (max 1 page). What you would do this morning.

1. **Is it still happening?** Could the attacker still have access, and why?
2. **The next 2 hours.** Your containment actions in the order you would take them, who does each, and the side effects of each (including on customers).
3. **Leadership update.** A message to the CEO of no more than 150 words.
4. **Notification.** Who needs to be told, by when, and why. Note any legal or contractual obligations you'd flag to the CEO and legal counsel.
5. **Reply to the on-call engineer.** A short Slack reply to the message in Pack A6.

#### B. Incident review (max 2 pages).

A draft blameless incident review you would share with engineering and leadership once the incident is contained. Write it from the evidence available now, plus your actions noted above, and mark anything you haven't confirmed.

### Part 2: Security review of PR #1842

Using Pack B, act as the security reviewer.

1. **Triage the scanner report.** For each SecBot finding: confirm, reject or re-rate it, with a one-line reason.
2. **Your own findings.** List anything the scanner missed, with severity and a short exploit scenario for each.
3. **Decision.** Would you approve, block, or approve with conditions? Say what must be fixed before merge and what can wait.
4. **Fix the two most important issues** in code, with at least one test that would have caught the bug. Pseudocode is fine for anything beyond that.
5. **Stop the class of bug.** In one paragraph explain how you would make this kind of issue less likely to reoccur.

---

## Submission steps

1. Put these in a private GitHub repo (an anonymous repo is fine) or a zip:
   - `part1a-incident-response.md`
   - `part1b-incident-review.md`
   - `part2-code-review.md` plus your code changes and test(s)
2. Email the link to `hr@disco.ac` by 5:30pm on the day before your interview.
3. Discussion of this exercise will form the basis of the first part of the technical interview.
