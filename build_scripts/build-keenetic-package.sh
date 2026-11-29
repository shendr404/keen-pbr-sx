#!/bin/sh
# build-keenetic-package.sh — Compile keen-pbr-sx inside an Entware build tree.
#
# Usage: scripts/build-keenetic-package.sh <workspace-dir> <entware-dir>
#
# This script is intended to run INSIDE the entware-builder Docker container
# (ghcr.io/maksimkurb/entware-builder:<config>), with the keen-pbr-sx source tree
# mounted at <workspace-dir>.
#
# <workspace-dir>  Path to the keen-pbr-sx source tree (contains version.mk, packages/, …)
# <entware-dir>    Path to the Entware build tree (e.g. /home/me/Entware)

set -eu

WORKSPACE="${1:?Usage: $0 <workspace-dir> <entware-dir>}"
ENTWARE_DIR="${2:?}"
FRONTEND_DIST="${KEEN_PBR_FRONTEND_DIST:-$WORKSPACE/frontend/dist}"
KEEN_PBR_RELEASE="$(bash "$WORKSPACE/build_scripts/resolve-version.sh" release "$WORKSPACE")"
KEEN_PBR_GIT_COMMIT="$(git -C "$WORKSPACE" rev-parse HEAD)"
KEEN_PBR_GIT_BRANCH="${GITHUB_REF_NAME:-$(git -C "$WORKSPACE" branch --show-current)}"

sh "$WORKSPACE/build_scripts/ensure-frontend-dist.sh" "$WORKSPACE" "$FRONTEND_DIST" keenetic

cd "$ENTWARE_DIR"
printf '\nsrc-link keenPbr %s/packages/keenetic\n' "$WORKSPACE" >> feeds.conf
./scripts/feeds update keenPbr
./scripts/feeds install -p keenPbr keen-pbr-sx
FEED_PKG_DIR=$(find package -type d -path '*/keen-pbr-sx' | grep '/package/feeds/' | head -1)
cp "$WORKSPACE/version.mk" "$FEED_PKG_DIR/version.mk"
cat "$WORKSPACE/packages/keenetic/packages.config" >> .config
make defconfig
CCACHE_LAUNCHER=
if [ -n "${CCACHE_DIR:-}" ]; then
    if ! command -v ccache >/dev/null 2>&1 && command -v apt-get >/dev/null 2>&1; then
        apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends ccache || true
    fi
    if command -v ccache >/dev/null 2>&1; then
        CCACHE_LAUNCHER="$(command -v ccache)"
        export CCACHE_COMPILERCHECK=content
        export CCACHE_MAXSIZE=500M
        ccache -z
    else
        echo "ccache unavailable; continuing without compiler cache" >&2
    fi
fi
make package/keen-pbr-sx/compile V=s "-j$(nproc)" \
    KEEN_PBR_CCACHE="$CCACHE_LAUNCHER" \
    KEEN_PBR_SRC="$WORKSPACE" \
    KEEN_PBR_FRONTEND_DIST="$FRONTEND_DIST" \
    KEEN_PBR_RELEASE="$KEEN_PBR_RELEASE" \
    KEEN_PBR_GIT_COMMIT="$KEEN_PBR_GIT_COMMIT" \
    KEEN_PBR_GIT_BRANCH="$KEEN_PBR_GIT_BRANCH" \
    KEEN_PBR_TARGET_VERSION="${KEENETIC_VERSION:-unknown}" \
    KEEN_PBR_TARGET_ARCH="${KEENETIC_CONFIG:-unknown}"
if [ -n "$CCACHE_LAUNCHER" ]; then ccache -s; fi
