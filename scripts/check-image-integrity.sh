#!/usr/bin/env bash
# check-image-integrity.sh - run hourly by a Wazuh <wodle name="command">.
# Compares every running container's image digest against an allow-list.
# Output lines are matched by rules 100833 (untrusted) / 100834 (no digest).
#
# Detective, not preventive: an image can run up to one interval before it is caught.
# Rebuild the allow-list on every legitimate image update:
#   docker images --digests --format '{{.Repository}}@{{.Digest}}' | grep -v '<none>' > $ALLOW
ALLOW=/var/ossec/etc/lists/known-image-digests.txt

[[ -r "$ALLOW" ]] || { echo "image_integrity: status=error reason=allowlist_missing"; exit 0; }

docker ps --format '{{.ID}} {{.Image}} {{.Names}}' | while read -r id image name; do
  img_id=$(docker inspect -f '{{.Image}}' "$id" 2>/dev/null)
  digest=$(docker inspect -f '{{if .RepoDigests}}{{index .RepoDigests 0}}{{end}}' "$img_id" 2>/dev/null)
  if [[ -z "$digest" ]]; then
    echo "image_integrity: status=no_digest container=$name image=$image"
  elif grep -qxF "$digest" "$ALLOW"; then
    echo "image_integrity: status=trusted container=$name digest=$digest"
  else
    echo "image_integrity: status=untrusted container=$name image=$image digest=$digest"
  fi
done
