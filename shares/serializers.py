from rest_framework import serializers
from .models import ShareLink


class ShareLinkSerializer(serializers.ModelSerializer):
    class Meta:
        model = ShareLink
        fields = (
            "id",
            "org",
            "created_by",
            "playlist",
            "title",
            "allow_download",
            "revoked",
            "artwork_key",
            "created_at",
        )
        read_only_fields = ("id", "org", "created_by", "artwork_key", "created_at")

    def validate_playlist(self, playlist):
        request = self.context.get("request")
        if request and playlist.org_id != request.user.org_id:
            raise serializers.ValidationError("Playlist does not belong to your organisation.")
        return playlist
