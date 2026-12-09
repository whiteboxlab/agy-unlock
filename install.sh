#!/usr/bin/env bash
set -euo pipefail

REPO="${AGY_UNLOCK_REPO:-whiteboxlab/agy-unlock}"
INSTALL_DIR="${AGY_UNLOCK_INSTALL_DIR:-$HOME/.local/bin}"
VERSION="${AGY_UNLOCK_VERSION:-latest}"

OS_RAW="$(uname -s)"
ARCH_RAW="$(uname -m)"

case "$OS_RAW" in
  Darwin) OS="macos" ;;
  Linux)  OS="linux" ;;
  *) echo "Unsupported OS: $OS_RAW" >&2; exit 1 ;;
esac

case "$ARCH_RAW" in
  x86_64|amd64) ARCH="x86_64" ;;
  arm64|aarch64) ARCH="aarch64" ;;
  *) echo "Unsupported architecture: $ARCH_RAW" >&2; exit 1 ;;
esac

ASSET="agy-unlock-${OS}-${ARCH}.tar.gz"
if [ "$VERSION" = "latest" ]; then
  URL="https://github.com/${REPO}/releases/latest/download/${ASSET}"
  SUM_URL="https://github.com/${REPO}/releases/latest/download/SHA256SUMS.txt"
else
  URL="https://github.com/${REPO}/releases/download/${VERSION}/${ASSET}"
  SUM_URL="https://github.com/${REPO}/releases/download/${VERSION}/SHA256SUMS.txt"
fi

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

echo "Downloading ${ASSET} from ${REPO}..."
curl -fsSL "$URL" -o "$TMP_DIR/$ASSET"

if curl -fsSL "$SUM_URL" -o "$TMP_DIR/SHA256SUMS.txt" 2>/dev/null; then
  EXPECTED="$(grep " ${ASSET}\$" "$TMP_DIR/SHA256SUMS.txt" | awk '{print $1}' || true)"
  if [ -n "$EXPECTED" ]; then
    if command -v sha256sum >/dev/null 2>&1; then
      ACTUAL="$(sha256sum "$TMP_DIR/$ASSET" | awk '{print $1}')"
    else
      ACTUAL="$(shasum -a 256 "$TMP_DIR/$ASSET" | awk '{print $1}')"
    fi
    if [ "$ACTUAL" != "$EXPECTED" ]; then
      echo "SHA-256 mismatch for ${ASSET}: expected ${EXPECTED}, got ${ACTUAL}" >&2
      exit 1
    fi
    echo "SHA-256 verified: ${ACTUAL}"
  fi
fi

mkdir -p "$INSTALL_DIR"
tar -xzf "$TMP_DIR/$ASSET" -C "$TMP_DIR"
chmod 0755 "$TMP_DIR/agy-unlock"
mv -f "$TMP_DIR/agy-unlock" "$INSTALL_DIR/agy-unlock"

echo ""
echo "✓ Installed: $INSTALL_DIR/agy-unlock"
case ":$PATH:" in
  *":$INSTALL_DIR:"*) ;;
  *)
    echo "  Add to PATH if needed: export PATH=\"$INSTALL_DIR:\$PATH\""
    ;;
esac
echo "  Run 'agy-unlock' for the guided menu, or:"
echo "    agy-unlock apply           # patch Desktop & CLI in place (hot-swaps while running)"
echo "    agy-unlock plugin install  # native in-app side panel + auto hot-patch (zero OS popups)"
echo "    agy-unlock shim install    # <1ms auto-heal before running agy"
