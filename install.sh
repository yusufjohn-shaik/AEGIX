#!/bin/sh
# Install a signed Aegix release on Linux or macOS.
#
# Usage:
#   curl -fsSL https://raw.githubusercontent.com/yusufjohn-shaik/AEGIX/main/install.sh | sh
#
# Environment:
#   AEGIX_VERSION       Release version without the leading "v" (default: latest)
#   AEGIX_INSTALL_DIR   Installation directory (default: $HOME/.local/bin)
#   AEGIX_NO_VERIFY     Set to 1 to skip Cosign verification when Cosign is present

set -eu

REPO="yusufjohn-shaik/AEGIX"
VERSION="${AEGIX_VERSION:-latest}"
INSTALL_DIR="${AEGIX_INSTALL_DIR:-$HOME/.local/bin}"

say() {
    printf '%s\n' "$*"
}

die() {
    printf 'error: %s\n' "$*" >&2
    exit 1
}

command -v curl >/dev/null 2>&1 || die "curl is required"
command -v tar >/dev/null 2>&1 || die "tar is required"

OS="$(uname -s)"
ARCH="$(uname -m)"

case "$OS" in
    Linux)
        case "$ARCH" in
            x86_64|amd64) TARGET="x86_64-unknown-linux-musl" ;;
            aarch64|arm64) TARGET="aarch64-unknown-linux-musl" ;;
            *) die "unsupported Linux architecture: $ARCH" ;;
        esac
        ;;
    Darwin)
        case "$ARCH" in
            x86_64) TARGET="x86_64-apple-darwin" ;;
            arm64|aarch64) TARGET="aarch64-apple-darwin" ;;
            *) die "unsupported macOS architecture: $ARCH" ;;
        esac
        ;;
    *)
        die "unsupported operating system: $OS (use the release archive directly)"
        ;;
esac

if [ "$VERSION" = "latest" ]; then
    RELEASE_URL="https://api.github.com/repos/$REPO/releases/latest"
else
    RELEASE_URL="https://api.github.com/repos/$REPO/releases/tags/v$VERSION"
fi

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT INT TERM

say "Fetching Aegix release metadata..."
curl -fsSL "$RELEASE_URL" -o "$TMP_DIR/release.json" \
    || die "could not fetch release metadata from $RELEASE_URL"

ARCHIVE="aegix-$TARGET.tar.gz"
ARCHIVE_URL="$(grep -o "https://[^\"]*$ARCHIVE" "$TMP_DIR/release.json" | head -n 1)"
SUMS_URL="$(grep -o 'https://[^"]*SHA256SUMS.txt' "$TMP_DIR/release.json" | head -n 1)"
BUNDLE_URL="$(grep -o 'https://[^"]*SHA256SUMS.txt.sigstore.json' "$TMP_DIR/release.json" | head -n 1)"

[ -n "$ARCHIVE_URL" ] || die "release does not contain $ARCHIVE"
[ -n "$SUMS_URL" ] || die "release does not contain SHA256SUMS.txt"

say "Downloading $ARCHIVE..."
curl -fsSL "$ARCHIVE_URL" -o "$TMP_DIR/$ARCHIVE"
curl -fsSL "$SUMS_URL" -o "$TMP_DIR/SHA256SUMS.txt"

if command -v sha256sum >/dev/null 2>&1; then
    (cd "$TMP_DIR" && grep " $ARCHIVE\$" SHA256SUMS.txt | sha256sum -c -) \
        || die "checksum verification failed"
elif command -v shasum >/dev/null 2>&1; then
    (cd "$TMP_DIR" && grep " $ARCHIVE\$" SHA256SUMS.txt | shasum -a 256 -c -) \
        || die "checksum verification failed"
else
    die "sha256sum or shasum is required to verify the download"
fi

if [ "${AEGIX_NO_VERIFY:-0}" != "1" ] && command -v cosign >/dev/null 2>&1 && [ -n "$BUNDLE_URL" ]; then
    say "Verifying the release signature with Cosign..."
    curl -fsSL "$BUNDLE_URL" -o "$TMP_DIR/SHA256SUMS.txt.sigstore.json"
    cosign verify-blob \
        --bundle "$TMP_DIR/SHA256SUMS.txt.sigstore.json" \
        --certificate-identity-regexp "https://github.com/$REPO/.github/workflows/release.yml@refs/tags/v.*" \
        --certificate-oidc-issuer "https://token.actions.githubusercontent.com" \
        "$TMP_DIR/SHA256SUMS.txt" >/dev/null \
        || die "Cosign signature verification failed"
elif [ "${AEGIX_NO_VERIFY:-0}" != "1" ]; then
    say "Cosign is not installed; checksum verification passed but the signature was not checked."
fi

mkdir -p "$INSTALL_DIR"
tar -xzf "$TMP_DIR/$ARCHIVE" -C "$TMP_DIR"
install -m 0755 "$TMP_DIR/aegix" "$INSTALL_DIR/aegix"
for doc in LICENSE THIRD_PARTY_LICENSES.md; do
    if [ -f "$TMP_DIR/$doc" ]; then
        install -m 0644 "$TMP_DIR/$doc" "$INSTALL_DIR/$doc"
    fi
done

say "Installed Aegix to $INSTALL_DIR/aegix"
"$INSTALL_DIR/aegix" --version
case ":$PATH:" in
    *":$INSTALL_DIR:"*) ;;
    *) say "Add $INSTALL_DIR to PATH to run 'aegix' from any directory." ;;
esac
