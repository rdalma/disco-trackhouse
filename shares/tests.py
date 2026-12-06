from unittest.mock import patch
from django.contrib.auth import get_user_model
from django.core import signing
from rest_framework.test import APITestCase

from assets.models import Playlist, Track
from orgs.models import Org
from .models import ShareLink
from .views import SHARE_TOKEN_SALT

User = get_user_model()


class ShareLinkSecurityTests(APITestCase):
    def setUp(self):
        self.org_a = Org.objects.create(name="Northbridge Records")
        self.org_b = Org.objects.create(name="Attacker Org")

        self.user_a = User.objects.create_user(username="alice", org=self.org_a, password="pw")
        self.user_b = User.objects.create_user(username="bob", org=self.org_b, password="pw")

        self.playlist_a = Playlist.objects.create(org=self.org_a, name="Unreleased Album")
        self.playlist_b = Playlist.objects.create(org=self.org_b, name="Bob Playlist")

        self.track_a = Track.objects.create(org=self.org_a, s3_key="orgs/1/master.wav")
        self.track_a.playlists.add(self.playlist_a)

        self.other_track_a = Track.objects.create(org=self.org_a, s3_key="orgs/1/other.wav")
        self.link_a = ShareLink.objects.create(
            org=self.org_a,
            created_by=self.user_a,
            playlist=self.playlist_a,
            title="Client Review",
        )
        self.link_b = ShareLink.objects.create(
            org=self.org_b,
            created_by=self.user_b,
            playlist=self.playlist_b,
            title="Bob Share",
        )

    @patch("shares.views.presign_get", return_value="https://s3.example/presigned")
    def test_open_share_blocks_track_outside_playlist_or_org(self, mock_presign):
        # Attacker uses their own valid share token to request Org A's track
        token_b = signing.dumps({"share_id": self.link_b.pk}, salt=SHARE_TOKEN_SALT)
        res = self.client.get(f"/s/{token_b}?track={self.track_a.pk}")
        self.assertEqual(res.status_code, 404)
        mock_presign.assert_not_called()

        # Also block a track in the same org that isn't on the shared playlist
        token_a = signing.dumps({"share_id": self.link_a.pk}, salt=SHARE_TOKEN_SALT)
        res_other = self.client.get(f"/s/{token_a}?track={self.other_track_a.pk}")
        self.assertEqual(res_other.status_code, 404)
        mock_presign.assert_not_called()

    def test_viewset_blocks_cross_tenant_read_url_and_org_spoofing(self):
        self.client.force_authenticate(user=self.user_b)

        # Cross-tenant retrieve & url minting must fail
        self.assertEqual(self.client.get(f"/sharelinks/{self.link_a.pk}/").status_code, 404)
        self.assertEqual(self.client.get(f"/sharelinks/{self.link_a.pk}/url/").status_code, 404)

        # Mass-assignment attempt to bind a new ShareLink to Org A's playlist must fail
        res = self.client.post(
            "/sharelinks/",
            {
                "org": self.org_a.pk,
                "playlist": self.playlist_a.pk,
                "title": "Hijacked",
                "allow_download": True,
            },
            format="json",
        )
        self.assertEqual(res.status_code, 400)
        self.assertFalse(ShareLink.objects.filter(title="Hijacked").exists())
