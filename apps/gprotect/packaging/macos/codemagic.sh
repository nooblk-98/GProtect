#!/bin/bash
# Build the Mac app on Codemagic with codemagic.yaml and download the disk image.
# Usage: codemagic.sh branch|tag NAME COMMIT OUTPUT_DIRECTORY
# Needs CODEMAGIC_API_TOKEN and CODEMAGIC_APP_ID.
# Set CODEMAGIC_BUILD to download from an existing build instead of starting one.
set -euo pipefail
kind=$1 name=$2 commit=$3 output=$4
api=${CODEMAGIC_API:-https://codemagic.io/api/v3}

# The token goes in through a file descriptor, so no process list shows it.
call() {
  curl --silent --show-error --fail-with-body --retry 3 --max-time 60 \
    --header @<(printf 'x-auth-token: %s\n' "$CODEMAGIC_API_TOKEN") "$@"
}

build=${CODEMAGIC_BUILD:-}
if [ -z "$build" ]; then
  body=$(jq -n --arg kind "$kind" --arg name "$name" '{workflow_id: "gprotect-macos", ($kind): $name}')
  # Without --retry: a repeated request could start a second build.
  started=$(call --retry 0 --json "$body" "$api/apps/$CODEMAGIC_APP_ID/builds") || {
    echo "Codemagic did not start the build: $(jq -r '.detail? // "no reason given"' <<<"$started" 2>/dev/null)" >&2
    exit 1
  }
  build=$(jq -r '.data.id // .data.build_id // .id // empty' <<<"$started")
  if [ -z "$build" ]; then
    echo "Codemagic's answer has no build id. It has: $(jq -c '[paths | map(tostring) | join(".")]' <<<"$started")" >&2
    exit 1
  fi
  echo "Started https://codemagic.io/app/$CODEMAGIC_APP_ID/build/$build"
  # A stopped job must not leave a build using up the free minutes.
  trap 'call --request POST "$api/builds/$build/cancel" >/dev/null || true; exit 1' INT TERM
fi

shown=
while :; do
  # A new build can be unknown for a moment, and now and then the answer is not JSON.
  if state=$(call "$api/builds/$build" 2>/dev/null) && status=$(jq -er '.data.status' <<<"$state" 2>/dev/null); then
    if [ "$status" != "$shown" ]; then
      echo "Codemagic: $status"
      shown=$status
    fi
    [ "$(jq -r '.data.finished_at' <<<"$state")" = null ] || break
  fi
  sleep "${CODEMAGIC_INTERVAL:-20}" &
  wait $!
done
trap - INT TERM
if [ "$status" != finished ]; then
  # Show why, so nobody has to look it up in Codemagic. The marker keeps
  # GitHub from reading commands in the log.
  marker=$(openssl rand -hex 16)
  echo "::stop-commands::$marker"
  actions=$(call "$api/builds/$build/actions" || true)
  jq -r '.data[]? | select(.status == "failed") | [.id, .name] | @tsv' <<<"$actions" |
    while IFS=$'\t' read -r id step; do
      echo "--- $step"
      call "$api/builds/$build/actions/$id/log?max_bytes=65536" |
        jq -r '.data | if type == "object" then (.log // .content // .text // .) else . end' || true
    done || jq -c . <<<"$actions" || true
  echo "::$marker::"
  echo "The Codemagic build ended as: $status" >&2
  exit 1
fi

# The branch may have moved on between the push and the build.
if ! jq -e --arg commit "${commit:0:7}" '.data.commit | tostring | contains($commit)' <<<"$state" >/dev/null; then
  echo "Codemagic built another commit than $commit" >&2
  exit 1
fi
# Codemagic puts the disk image in a zip file.
IFS=$'\t' read -r file url < <(jq -r '.data.artifacts[]? | select(.name | endswith("_artifacts.zip")) |
  [.name, .short_lived_download_url] | @tsv' <<<"$state") || {
  echo "Codemagic has no zip file of artifacts, only: $(jq -c '[.data.artifacts[]?.name]' <<<"$state")" >&2
  exit 1
}
[ -z "${GITHUB_ACTIONS:-}" ] || echo "::add-mask::$url"
zip=$(mktemp)
curl --silent --show-error --fail --location --retry 3 --output "$zip" "$url"
echo "$file has:"
unzip -Z1 "$zip"
mkdir -p "$output"
unzip -q -j "$zip" '*.dmg' -d "$output"
rm "$zip"
