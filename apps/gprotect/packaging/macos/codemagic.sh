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
  # A new build can be unknown for a moment.
  if state=$(call "$api/builds/$build" 2>/dev/null); then
    status=$(jq -r '.data.status' <<<"$state")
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
mkdir -p "$output"
# Print "file name, address" for each disk image in a list of artifacts.
images() {
  jq -r '.[]? | (.short_lived_download_url // .url // empty) as $url |
    [.name // "", ($url | split("?")[0])] | map(split("/") | last | select(endswith(".dmg")))[0] // empty |
    [., $url] | @tsv'
}
found=$(jq -c '.data.artifacts' <<<"$state" | images)
if [ -z "$found" ]; then
  # The older API lists them as well.
  old=$(call "${CODEMAGIC_OLD_API:-https://api.codemagic.io}/builds/$build" || true)
  found=$(jq -c '.build.artefacts' <<<"$old" | images)
fi
if [ -z "$found" ]; then
  echo "Codemagic lists no disk image. Artifacts in the new and the old API, without addresses:" >&2
  jq -c '.data.artifacts | if type == "array" then map(del(.. | strings | select(test("://")))) else . end' <<<"$state" >&2 || true
  jq -c '.build.artefacts | if type == "array" then map(del(.. | strings | select(test("://")))) else . end' <<<"$old" >&2 || true
  exit 1
fi
while IFS=$'\t' read -r file url; do
  [ -z "${GITHUB_ACTIONS:-}" ] || echo "::add-mask::$url"
  # Only Codemagic itself gets the token, not a storage server it points to.
  case "$url" in
    https://api.codemagic.io/* | https://codemagic.io/*) next=$(call --max-time 600 --output "$output/$file" --write-out '%{redirect_url}' "$url") ;;
    *) next=$url ;;
  esac
  if [ -n "$next" ]; then
    [ -z "${GITHUB_ACTIONS:-}" ] || echo "::add-mask::$next"
    curl --silent --show-error --fail --location --retry 3 --output "$output/$file" "$next"
  fi
  # A disk image ends with a block that starts with "koly".
  if [ "$(tail -c 512 "$output/$file" | head -c 4 | tr -d '\0')" != koly ]; then
    echo "$file is not a disk image" >&2
    exit 1
  fi
  echo "Downloaded $file"
done <<<"$found"
