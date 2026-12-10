#!/bin/sh
# Universal installer for rship (Linux / macOS)
# Usage: curl -fsSL https://hua0512.github.io/rship/install.sh | sh
# Options:
#   -v, --version <tag>        Install a specific release tag (e.g. v0.1.0; default: latest)
#   -d, --dir <path>           Target installation directory
#       --libc <auto|gnu|musl> Linux libc target (default: auto; gnu if glibc >= 2.28, else musl)
#       --no-verify            Skip all verification (checksum and build provenance)
#       --no-attestation       Skip the build-provenance check (the checksum is still verified)
#       --require-attestation  Fail unless build provenance is verified
#   -h, --help                 Print help and exit
#
# What gets verified:
#   1. Integrity: the archive's SHA-256 must match SHA256SUMS.txt from the same release.
#      That file is published next to the archive, so this catches a corrupted or
#      truncated download, not a release whose files were replaced together.
#   2. Build provenance (releases after v0.1.1): if the GitHub CLI `gh` is installed and
#      logged in, `gh attestation verify` checks the Sigstore-signed attestation that
#      hua0512/rship's release workflow (.github/workflows/release.yml) created for the
#      archive when it built the release tag. If that check fails, nothing is installed.
#      If `gh` is missing, too old, or not logged in, the installer says that provenance
#      was not checked and continues, unless RSHIP_REQUIRE_ATTESTATION=1 is set.
#
# The whole script is one function called on the last line, so a download cut off
# part-way through `curl | sh` runs nothing.

set -eu

REPO="hua0512/rship"
# Releases up to and including this version were published before the release workflow
# signed build provenance, so they have no attestation to check.
LAST_UNATTESTED_VERSION="0.1.1"

say() {
  printf '%s\n' "[rship] $*"
}

err() {
  printf '%s\n' "[rship] error: $*" >&2
  exit 1
}

usage() {
  cat <<'EOF'
Install prebuilt rship binary from GitHub Releases.

USAGE:
  curl -fsSL https://hua0512.github.io/rship/install.sh | sh
  curl -fsSL https://hua0512.github.io/rship/install.sh | sh -s -- [OPTIONS]

OPTIONS:
  -v, --version <tag>        Release tag to install (e.g. v0.1.0; default: latest)
  -d, --dir <path>           Install directory (default: /usr/local/bin if root, else ~/.local/bin)
      --libc <auto|gnu|musl> Linux libc variant (default: auto; gnu if glibc >= 2.28, else musl)
      --no-verify            Skip all verification (SHA-256 checksum and build provenance)
      --no-attestation       Skip the build-provenance check; still verify the SHA-256 checksum
      --require-attestation  Fail unless build provenance is verified (needs `gh`, logged in)
  -h, --help                 Show this help message

VERIFICATION:
  The archive's SHA-256 is always checked against the release's SHA256SUMS.txt.
  For releases after v0.1.1, if the GitHub CLI (`gh`) is installed and logged in, the
  installer also runs `gh attestation verify` to check that the archive was built by
  hua0512/rship's release workflow from the release tag, and refuses to install if that
  check fails. Without `gh`, only the checksum is verified, and the installer says so.

ENVIRONMENT:
  RSHIP_VERSION                Same as --version
  RSHIP_INSTALL_DIR            Same as --dir
  RSHIP_LIBC                   Same as --libc (auto, gnu, or musl)
  RSHIP_NO_VERIFY=1            Same as --no-verify
  RSHIP_NO_ATTESTATION=1       Same as --no-attestation
  RSHIP_REQUIRE_ATTESTATION=1  Same as --require-attestation
EOF
}

have_cmd() {
  command -v "$1" >/dev/null 2>&1
}

download_file() {
  _url="$1"
  _dest="$2"
  if have_cmd curl; then
    curl -fsSL "$_url" -o "$_dest"
  elif have_cmd wget; then
    wget -qO "$_dest" "$_url"
  else
    err "curl or wget is required to download release artifacts"
  fi
}

resolve_latest_version() {
  _tag=""
  if have_cmd curl; then
    _effective="$(curl -fsSLI -o /dev/null -w '%{url_effective}' "https://github.com/${REPO}/releases/latest" || true)"
    _tag="$(printf '%s' "$_effective" | sed 's|.*/||')"
    if [ "$_tag" = "latest" ]; then
      _tag=""
    fi
  fi

  if [ -z "$_tag" ]; then
    _api_tmp="$TMP_DIR/latest.json"
    download_file "https://api.github.com/repos/${REPO}/releases/latest" "$_api_tmp"
    _tag="$(sed -n 's/.*"tag_name"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' "$_api_tmp" | head -n 1)"
  fi

  [ -n "$_tag" ] || err "could not resolve latest release tag from github.com/${REPO}/releases"
  printf '%s' "$_tag"
}

sha256_file() {
  _file="$1"
  if have_cmd sha256sum; then
    sha256sum "$_file" | awk '{print $1}'
  elif have_cmd shasum; then
    shasum -a 256 "$_file" | awk '{print $1}'
  elif have_cmd openssl; then
    openssl dgst -sha256 "$_file" | awk '{print $NF}'
  else
    return 1
  fi
}

detect_linux_libc() {
  _glibc_ver=""
  if have_cmd getconf; then
    _raw="$(getconf GNU_LIBC_VERSION 2>/dev/null || true)"
    case "$_raw" in
      glibc\ *|GLIBC\ *)
        _glibc_ver="$(printf '%s' "$_raw" | awk '{print $2}')"
        ;;
    esac
  fi

  if [ -z "$_glibc_ver" ] && have_cmd ldd; then
    _ldd_out="$(ldd --version 2>&1 || true)"
    case "$_ldd_out" in
      *musl*)
        printf '%s' "musl"
        return 0
        ;;
      *GLIBC*|*"GNU libc"*|*"GNU C Library"*)
        _glibc_ver="$(printf '%s\n' "$_ldd_out" | head -n 1 | sed -n 's/.* \([0-9][0-9]*\.[0-9][0-9]*\).*/\1/p')"
        ;;
    esac
  fi

  if [ -n "$_glibc_ver" ]; then
    _maj="$(printf '%s' "$_glibc_ver" | cut -d. -f1)"
    _min="$(printf '%s' "$_glibc_ver" | cut -d. -f2)"
    case "$_maj:$_min" in
      *[!0-9:]*|:|*:|:* )
        ;;
      *)
        if [ "$_maj" -gt 2 ] || { [ "$_maj" -eq 2 ] && [ "$_min" -ge 28 ]; }; then
          printf '%s' "gnu"
          return 0
        fi
        ;;
    esac
  fi

  printf '%s' "musl"
}

# Succeed if release tag $1 is newer than LAST_UNATTESTED_VERSION, i.e. it was published
# with a signed build-provenance attestation. A tag that is not vMAJOR.MINOR.PATCH counts
# as attested, so an odd tag name cannot be used to skip the check.
release_is_attested() {
  _core="$(printf '%s' "${1#v}" | sed 's/[-+].*$//')"
  case "$_core" in
    *[!0-9.]*|.*|*.|*..*) return 0 ;;
  esac
  _a_maj="$(printf '%s' "$_core" | cut -d. -f1)"
  _a_min="$(printf '%s' "$_core" | cut -d. -f2)"
  _a_pat="$(printf '%s' "$_core" | cut -d. -f3)"
  _b_maj="$(printf '%s' "$LAST_UNATTESTED_VERSION" | cut -d. -f1)"
  _b_min="$(printf '%s' "$LAST_UNATTESTED_VERSION" | cut -d. -f2)"
  _b_pat="$(printf '%s' "$LAST_UNATTESTED_VERSION" | cut -d. -f3)"
  case "${_a_maj}:${_a_min}:${_a_pat}" in
    *::*|:*|*:) return 0 ;;
  esac
  if [ "$_a_maj" -ne "$_b_maj" ]; then
    [ "$_a_maj" -gt "$_b_maj" ]
  elif [ "$_a_min" -ne "$_b_min" ]; then
    [ "$_a_min" -gt "$_b_min" ]
  else
    [ "$_a_pat" -gt "$_b_pat" ]
  fi
}

# Provenance could not be checked (as opposed to failing the check).
provenance_unchecked() {
  if [ "$REQUIRE_ATTESTATION" = "1" ]; then
    err "build provenance of ${ARCHIVE} could not be verified: $1 (--require-attestation / RSHIP_REQUIRE_ATTESTATION=1 is set)"
  fi
  say "Build provenance NOT verified: $1."
  say "Only the SHA-256 checksum was verified. SHA256SUMS.txt comes from the same release as the"
  say "archive, so this proves the download is intact, not who built it."
  if [ "$2" = "attested" ]; then
    say "To check provenance yourself (needs the GitHub CLI):"
    say "  gh attestation verify ${ARCHIVE} --repo ${REPO} --signer-workflow ${REPO}/.github/workflows/release.yml"
  fi
}

verify_provenance() {
  _archive_path="$1"
  if [ "$NO_ATTESTATION" = "1" ]; then
    provenance_unchecked "skipped by --no-attestation / RSHIP_NO_ATTESTATION=1" "attested"
    return 0
  fi
  if ! release_is_attested "$VERSION"; then
    provenance_unchecked "${VERSION} was published before rship releases carried signed build provenance" "legacy"
    return 0
  fi
  if ! have_cmd gh; then
    provenance_unchecked "the GitHub CLI (gh) is not installed" "attested"
    return 0
  fi
  _gh_help="$(gh attestation verify --help 2>&1 || true)"
  for _flag in --signer-workflow --source-ref --deny-self-hosted-runners; do
    case "$_gh_help" in
      *"$_flag"*) ;;
      *)
        provenance_unchecked "the installed gh does not support 'gh attestation verify ${_flag}' (update gh)" "attested"
        return 0
        ;;
    esac
  done

  say "Verifying build provenance with gh attestation verify..."
  _gh_log="${TMP_DIR}/gh-attestation.log"
  _gh_status=0
  GH_HOST=github.com gh attestation verify "$_archive_path" \
    --repo "$REPO" \
    --signer-workflow "${REPO}/.github/workflows/release.yml" \
    --source-ref "refs/tags/${VERSION}" \
    --deny-self-hosted-runners >"$_gh_log" 2>&1 || _gh_status=$?

  case "$_gh_status" in
    0)
      say "Verified build provenance: ${ARCHIVE} was built by ${REPO}'s release workflow from tag ${VERSION}."
      ;;
    4)
      # gh exits 4 when it has no credentials; the attestation API needs a login.
      provenance_unchecked "gh is not logged in (run 'gh auth login' or set GH_TOKEN)" "attested"
      ;;
    *)
      sed 's/^/[rship]   gh: /' "$_gh_log" >&2
      err "build provenance verification FAILED for ${ARCHIVE}; nothing was installed. The archive may have been tampered with. If you are sure this is a gh or network problem, re-run with --no-attestation to install with checksum verification only."
      ;;
  esac
}

main() {
  VERSION="${RSHIP_VERSION:-}"
  INSTALL_DIR="${RSHIP_INSTALL_DIR:-}"
  LIBC="${RSHIP_LIBC:-auto}"
  NO_VERIFY="${RSHIP_NO_VERIFY:-0}"
  NO_ATTESTATION="${RSHIP_NO_ATTESTATION:-0}"
  REQUIRE_ATTESTATION="${RSHIP_REQUIRE_ATTESTATION:-0}"
  ARCHIVE=""

  while [ "$#" -gt 0 ]; do
    case "$1" in
      -v|--version)
        [ "$#" -ge 2 ] || err "missing value for $1"
        VERSION="$2"
        shift 2
        ;;
      --version=*)
        VERSION="${1#*=}"
        shift
        ;;
      -d|--dir)
        [ "$#" -ge 2 ] || err "missing value for $1"
        INSTALL_DIR="$2"
        shift 2
        ;;
      --dir=*)
        INSTALL_DIR="${1#*=}"
        shift
        ;;
      --libc)
        [ "$#" -ge 2 ] || err "missing value for $1"
        LIBC="$2"
        shift 2
        ;;
      --libc=*)
        LIBC="${1#*=}"
        shift
        ;;
      --no-verify)
        NO_VERIFY="1"
        shift
        ;;
      --no-attestation)
        NO_ATTESTATION="1"
        shift
        ;;
      --require-attestation)
        REQUIRE_ATTESTATION="1"
        shift
        ;;
      -h|--help)
        usage
        exit 0
        ;;
      *)
        err "unknown argument: $1 (pass --help for usage)"
        ;;
    esac
  done

  if [ "$REQUIRE_ATTESTATION" = "1" ]; then
    if [ "$NO_VERIFY" = "1" ]; then
      err "--require-attestation cannot be combined with --no-verify"
    fi
    if [ "$NO_ATTESTATION" = "1" ]; then
      err "--require-attestation cannot be combined with --no-attestation"
    fi
  fi

  OS="$(uname -s)"
  ARCH="$(uname -m)"
  FALLBACK_TARGET=""

  case "$OS" in
    Linux)
      LIBC="$(printf '%s' "$LIBC" | tr '[:upper:]' '[:lower:]')"
      case "$LIBC" in
        auto)
          RESOLVED_LIBC="$(detect_linux_libc)"
          ;;
        gnu|musl)
          RESOLVED_LIBC="$LIBC"
          ;;
        *)
          err "invalid --libc value: $LIBC (expected: auto, gnu, or musl)"
          ;;
      esac
      case "$ARCH" in
        x86_64|amd64)
          TARGET="x86_64-unknown-linux-${RESOLVED_LIBC}"
          if [ "$LIBC" = "auto" ] && [ "$RESOLVED_LIBC" = "gnu" ]; then
            FALLBACK_TARGET="x86_64-unknown-linux-musl"
          fi
          ;;
        aarch64|arm64)
          TARGET="aarch64-unknown-linux-${RESOLVED_LIBC}"
          if [ "$LIBC" = "auto" ] && [ "$RESOLVED_LIBC" = "gnu" ]; then
            FALLBACK_TARGET="aarch64-unknown-linux-musl"
          fi
          ;;
        *)
          err "unsupported Linux architecture: $ARCH (see https://github.com/${REPO}/releases)"
          ;;
      esac
      ;;
    Darwin)
      case "$ARCH" in
        arm64|aarch64)
          TARGET="aarch64-apple-darwin"
          ;;
        x86_64|amd64)
          TARGET="x86_64-apple-darwin"
          ;;
        *)
          err "unsupported macOS architecture: $ARCH"
          ;;
      esac
      ;;
    *)
      err "unsupported operating system: $OS (on Windows, use install.ps1)"
      ;;
  esac

  have_cmd tar || err "tar is required to extract release archives"

  TMP_DIR="$(mktemp -d 2>/dev/null || mktemp -d -t rship-install)"
  trap 'rm -rf "$TMP_DIR"' EXIT
  trap 'rm -rf "$TMP_DIR"; exit 130' INT
  trap 'rm -rf "$TMP_DIR"; exit 143' TERM

  if [ -z "$VERSION" ]; then
    say "Resolving latest release..."
    VERSION="$(resolve_latest_version)"
  else
    VERSION="v${VERSION#v}"
  fi

  if [ -z "$INSTALL_DIR" ]; then
    if [ "$(id -u)" -eq 0 ]; then
      INSTALL_DIR="/usr/local/bin"
    else
      INSTALL_DIR="${HOME}/.local/bin"
    fi
  fi

  STEM="rship-${VERSION}-${TARGET}"
  ARCHIVE="${STEM}.tar.gz"
  BASE_URL="https://github.com/${REPO}/releases/download/${VERSION}"

  say "Downloading ${ARCHIVE}..."
  if [ -n "$FALLBACK_TARGET" ]; then
    if ! download_file "${BASE_URL}/${ARCHIVE}" "${TMP_DIR}/${ARCHIVE}" 2>/dev/null; then
      TARGET="$FALLBACK_TARGET"
      STEM="rship-${VERSION}-${TARGET}"
      ARCHIVE="${STEM}.tar.gz"
      say "gnu archive unavailable for ${VERSION}; falling back to ${ARCHIVE}..."
      download_file "${BASE_URL}/${ARCHIVE}" "${TMP_DIR}/${ARCHIVE}"
    fi
  else
    download_file "${BASE_URL}/${ARCHIVE}" "${TMP_DIR}/${ARCHIVE}"
  fi

  if [ "$NO_VERIFY" != "1" ]; then
    say "Verifying SHA-256 checksum..."
    download_file "${BASE_URL}/SHA256SUMS.txt" "${TMP_DIR}/SHA256SUMS.txt"
    EXPECTED_SHA="$(awk -v f="$ARCHIVE" '$2 == f || $2 == ("*" f) { print $1; exit }' "${TMP_DIR}/SHA256SUMS.txt")"
    [ -n "$EXPECTED_SHA" ] || err "checksum entry for ${ARCHIVE} not found in SHA256SUMS.txt"
    ACTUAL_SHA="$(sha256_file "${TMP_DIR}/${ARCHIVE}")" || err "sha256sum, shasum, or openssl is required for verification (or pass --no-verify)"
    [ "$ACTUAL_SHA" = "$EXPECTED_SHA" ] || err "checksum mismatch for ${ARCHIVE} (expected ${EXPECTED_SHA}, got ${ACTUAL_SHA})"
    verify_provenance "${TMP_DIR}/${ARCHIVE}"
  else
    say "WARNING: --no-verify set; neither the checksum nor the build provenance of ${ARCHIVE} was verified."
  fi

  tar -xzf "${TMP_DIR}/${ARCHIVE}" -C "${TMP_DIR}"

  SRC_BIN="${TMP_DIR}/${STEM}/rship"
  if [ ! -f "$SRC_BIN" ]; then
    SRC_BIN="$(find "$TMP_DIR" -type f -name rship | head -n 1 || true)"
  fi
  [ -n "$SRC_BIN" ] && [ -f "$SRC_BIN" ] || err "rship binary not found inside ${ARCHIVE}"

  mkdir -p "$INSTALL_DIR"
  STAGED_BIN="${INSTALL_DIR}/.rship.tmp.$$"
  cp "$SRC_BIN" "$STAGED_BIN"
  chmod 755 "$STAGED_BIN"
  mv -f "$STAGED_BIN" "${INSTALL_DIR}/rship"

  INSTALLED_VER="$("${INSTALL_DIR}/rship" --version 2>/dev/null || printf '%s' "$VERSION")"
  say "Installed ${INSTALLED_VER} to ${INSTALL_DIR}/rship"

  case ":${PATH}:" in
    *:"${INSTALL_DIR}":*) ;;
    *)
      say "Note: ${INSTALL_DIR} is not on your PATH. Add it cleanly to your shell profile:"
      say "  export PATH=\"${INSTALL_DIR}:\$PATH\""
      ;;
  esac
}

main "$@"
