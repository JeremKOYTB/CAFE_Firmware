#!/usr/bin/env bash
set -euo pipefail

TAG="${WAVE_TAG:?WAVE_TAG is required}"
ITEM=$(echo "${QUEUE_JSON:-[]}" | jq -c --arg tag "$TAG" '.[] | select(.tag == $tag)')
M_IDX=$(echo "$ITEM" | jq -r '.m_idx // 999')

if [ ! -s release_notes.md ] || [ ! -s release_title.txt ]; then
  echo "ERROR: Missing release_notes.md or release_title.txt for $TAG"
  exit 1
fi
FINAL_RELEASE_TITLE=$(head -n 1 release_title.txt | tr -d '\r')

ASSETS=()
for archive in Firmware.*.zip Extracted.Firmware.*.zip; do
  if [ -f "$archive" ]; then
    ASSETS+=("$archive")
  fi
done
if [ ${#ASSETS[@]} -eq 0 ]; then
  echo "ERROR: No archives generated for $TAG"
  exit 1
fi

if [ "$M_IDX" -ge 999 ] 2>/dev/null; then
  RELEASE_DATE=$(date +"%Y-%m-%dT%H:%M:%S%z")
else
  DAYS_AGO=$((200 - M_IDX))
  RELEASE_DATE=$(date -d "$DAYS_AGO days ago" +"%Y-%m-%dT%H:%M:%S%z")
fi

git config user.name "github-actions[bot]"
git config user.email "41898282+github-actions[bot]@users.noreply.github.com"

gh release delete "$TAG" -R "$GITHUB_REPOSITORY" -y --cleanup-tag 2>/dev/null || true
git push origin --delete "$TAG" 2>/dev/null || true
git tag -d "$TAG" 2>/dev/null || true

export GIT_AUTHOR_DATE="$RELEASE_DATE"
export GIT_COMMITTER_DATE="$RELEASE_DATE"

git rm -rf --cached .github/workflows 2>/dev/null || true
NEW_TREE=$(git write-tree)
NEW_COMMIT=$(git commit-tree "$NEW_TREE" -m "Release $TAG")
git reset HEAD .github/workflows 2>/dev/null || true

git tag -a "$TAG" "$NEW_COMMIT" -m "$FINAL_RELEASE_TITLE"
git push origin "$TAG"

gh release create "$TAG" "${ASSETS[@]}" \
  --draft \
  --title "$FINAL_RELEASE_TITLE" \
  --notes-file release_notes.md \
  -R "$GITHUB_REPOSITORY"

echo "Staged draft release $TAG (${#ASSETS[@]} assets)."
rm -f Firmware.*.zip Extracted.Firmware.*.zip release_notes.md release_title.txt
