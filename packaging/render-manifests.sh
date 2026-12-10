#!/bin/sh
# Fill in the Homebrew formula and Scoop manifest templates for one release.
#
# Usage: sh packaging/render-manifests.sh <tag> <SHA256SUMS.txt> <out-dir>
#   e.g. sh packaging/render-manifests.sh v0.1.2 artifacts/SHA256SUMS.txt artifacts
#
# Writes <out-dir>/rship.rb and <out-dir>/rship.json. The release workflow runs this
# before attesting, so both files are signed and attached to the GitHub Release; copy
# them into the tap / bucket. Fails if any archive is missing from SHA256SUMS.txt.

set -eu

die() {
  printf '%s\n' "render-manifests: $*" >&2
  exit 1
}

[ "$#" -eq 3 ] || die "usage: $0 <tag> <SHA256SUMS.txt> <out-dir>"

TAG="$1"
SUMS="$2"
OUT_DIR="$3"
HERE="$(cd "$(dirname "$0")" && pwd)"

VERSION="${TAG#v}"
printf '%s' "$VERSION" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+([-+][0-9A-Za-z.+-]+)?$' \
  || die "tag \`$TAG\` is not vMAJOR.MINOR.PATCH"
[ -f "$SUMS" ] || die "checksum file not found: $SUMS"
mkdir -p "$OUT_DIR"

# Print the SHA-256 recorded for the archive of <target>, or fail.
sha_for() {
  _file="rship-v${VERSION}-$1"
  _sha="$(awk -v f="$_file" '$2 == f || $2 == ("*" f) { print $1; exit }' "$SUMS")"
  printf '%s' "$_sha" | grep -Eq '^[0-9a-f]{64}$' \
    || die "no SHA-256 for ${_file} in ${SUMS}"
  printf '%s' "$_sha"
}

SHA_AARCH64_DARWIN="$(sha_for aarch64-apple-darwin.tar.gz)"
SHA_X86_64_DARWIN="$(sha_for x86_64-apple-darwin.tar.gz)"
SHA_AARCH64_LINUX_GNU="$(sha_for aarch64-unknown-linux-gnu.tar.gz)"
SHA_X86_64_LINUX_GNU="$(sha_for x86_64-unknown-linux-gnu.tar.gz)"
SHA_WINDOWS_MSVC="$(sha_for x86_64-pc-windows-msvc.zip)"

# Values are a validated version string and lowercase hex digests, so none of them
# contains `|`, `&`, or `\` that sed would interpret.
render() {
  sed \
    -e "s|REPLACE_WITH_VERSION|${VERSION}|g" \
    -e "s|REPLACE_WITH_SHA256_AARCH64_DARWIN|${SHA_AARCH64_DARWIN}|g" \
    -e "s|REPLACE_WITH_SHA256_X86_64_DARWIN|${SHA_X86_64_DARWIN}|g" \
    -e "s|REPLACE_WITH_SHA256_AARCH64_LINUX_GNU|${SHA_AARCH64_LINUX_GNU}|g" \
    -e "s|REPLACE_WITH_SHA256_X86_64_LINUX_GNU|${SHA_X86_64_LINUX_GNU}|g" \
    -e "s|REPLACE_WITH_SHA256_WINDOWS_MSVC|${SHA_WINDOWS_MSVC}|g" \
    "$1" > "$2"
  if grep -q 'REPLACE_WITH_' "$2"; then
    die "unfilled placeholder left in $2"
  fi
}

render "${HERE}/homebrew/rship.rb" "${OUT_DIR}/rship.rb"
render "${HERE}/scoop/rship.json" "${OUT_DIR}/rship.json"
printf '%s\n' "rendered ${OUT_DIR}/rship.rb and ${OUT_DIR}/rship.json for v${VERSION}"
