#!/usr/bin/env bash
# Usage: publish.sh BRANCH DIRECTORY MESSAGE
# Make DIRECTORY the whole content of BRANCH, then purge changed DAT files from jsDelivr.
set -Eeuo pipefail
branch="$1" directory="$2" message="$3"
ci="$(dirname "$0")"

head=''
if git fetch --no-tags --depth=3 --filter=blob:none origin "+refs/heads/$branch:refs/remotes/origin/$branch"; then
  head="$(git rev-parse "origin/$branch")"
else
  # Exit code 2: the branch does not exist yet. Anything else is a real failure.
  status=0
  git ls-remote --exit-code --heads origin "refs/heads/$branch" >/dev/null || status=$?
  (( status == 2 )) || { echo "Cannot fetch $branch" >&2; exit 1; }
fi

export GIT_INDEX_FILE="${RUNNER_TEMP:-/tmp}/publish-$branch.index"
git read-tree --empty
git --work-tree="$directory" add -A
tree="$(git write-tree)"
unset GIT_INDEX_FILE
python3 "$ci/publish.py" --branch "$branch" --tree "$tree" --expected "$head" \
  --message "$message $(date -u +'%Y-%m-%dT%H:%M:%SZ')"

[[ -n "$head" ]] || exit 0
git diff --name-only --no-renames "$head" "$tree" -- '*.dat' '*.hash' | while IFS= read -r file; do
  # The files are already published: a CDN failure only delays them.
  curl -fsS --retry 3 --connect-timeout 10 --max-time 30 \
    "https://purge.jsdelivr.net/gh/${GITHUB_REPOSITORY}@${branch}/${file}" ||
    echo "::warning::jsDelivr purge failed: ${branch}/${file}"
done
