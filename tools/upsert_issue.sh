#!/usr/bin/env bash
# Script: upsert_issue.sh
# Purpose: Keep ONE tracking issue per report: open it, update it, or close it when nothing is left
# Usage: upsert_issue.sh "Issue Title" body.md count.txt
# Requirements: gh, jq, GH_TOKEN with issues:write, GITHUB_REPOSITORY
set -euo pipefail

title=$1
body=$2
count=$(tr -d '[:space:]' < "$3")
[[ $count =~ ^[0-9]+$ ]] || { echo "Count file does not hold a number" >&2; exit 2; }

# GitHub rejects issue bodies over 65,536 characters.
short=$(mktemp)
trap 'rm -f "$short"' EXIT
head -c 60000 "$body" | iconv -c -f UTF-8 -t UTF-8 > "$short" || true
if [ "$(wc -c < "$body")" -gt 60000 ]; then
  printf '\n\n_Shortened. The full report is in the workflow run._\n' >> "$short"
fi

issue=$(gh issue list --repo "$GITHUB_REPOSITORY" --state open --search "in:title \"$title\"" \
  --limit 100 --json number,title | jq -r --arg t "$title" 'map(select(.title == $t)) | first | .number // empty')

if [ -n "$issue" ]; then
  gh issue edit "$issue" --repo "$GITHUB_REPOSITORY" --body-file "$short" > /dev/null
  if [ "$count" -eq 0 ]; then
    gh issue close "$issue" --repo "$GITHUB_REPOSITORY" --reason completed --comment "Nothing left to review."
  fi
  echo "Updated #$issue ($count open)."
elif [ "$count" -gt 0 ]; then
  gh issue create --repo "$GITHUB_REPOSITORY" --title "$title" --body-file "$short"
else
  echo "Nothing to review; no issue opened."
fi
