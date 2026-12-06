from django.core import signing
from django.http import HttpResponseRedirect
from django.shortcuts import get_object_or_404
from rest_framework import permissions, viewsets
from rest_framework.decorators import action, api_view, permission_classes
from rest_framework.response import Response

from assets.models import Track
from .models import ShareLink
from .serializers import ShareLinkSerializer
from .storage import presign_get

SHARE_TOKEN_SALT = "shares.open_share.v2"


class ShareLinkViewSet(viewsets.ModelViewSet):
    serializer_class = ShareLinkSerializer
    permission_classes = [permissions.IsAuthenticated]

    def get_queryset(self):
        return ShareLink.objects.filter(org_id=self.request.user.org_id)

    def perform_create(self, serializer):
        serializer.save(org_id=self.request.user.org_id, created_by=self.request.user)

    @action(detail=True, methods=["get"])
    def url(self, request, pk=None):
        link = self.get_object()
        token = signing.dumps({"share_id": link.pk}, salt=SHARE_TOKEN_SALT)
        return Response({"url": f"https://app.trackhouse.example/s/{token}"})

    @action(detail=False, methods=["get"])
    def search(self, request):
        q = request.query_params.get("q", "")
        rows = self.get_queryset().filter(title__icontains=q).values("id", "title")
        return Response(list(rows))


@api_view(["GET"])
@permission_classes([permissions.AllowAny])
def open_share(request, token):
    """Public endpoint: recipients of a share link stream or download a track."""
    try:
        data = signing.loads(token, salt=SHARE_TOKEN_SALT)
    except signing.BadSignature:
        return Response(status=404)

    link = get_object_or_404(ShareLink, pk=data.get("share_id"))
    if link.revoked:
        return Response(status=410)

    track_id = request.GET.get("track")
    if not track_id or not track_id.isdigit():
        return Response({"error": "Invalid track parameter."}, status=400)

    track = get_object_or_404(
        Track,
        pk=int(track_id),
        org_id=link.org_id,
        playlists=link.playlist_id,
    )
    expires = 900 if link.allow_download else 3600
    return HttpResponseRedirect(presign_get(track.s3_key, expires=expires))


# Pseudocode for import_artwork SSRF hardening:
# @api_view(["POST"])
# @permission_classes([permissions.IsAuthenticated])
# def import_artwork(request, pk):
#     link = get_object_or_404(ShareLink, pk=pk, org_id=request.user.org_id)
#     url = request.data.get("url", "")
#     # 1. Parse URL, allow only https (or http/https).
#     # 2. Resolve DNS -> reject private, loopback, link-local (169.254.0.0/16), reserved IPs.
#     # 3. Fetch with allow_redirects=False (or re-validate each hop), stream=True, max 5 MB.
#     # 4. Verify Content-Type + Pillow Image.verify(); on failure return generic 400 (never resp.text).
