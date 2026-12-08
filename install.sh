#!/bin/sh
# Guard scanner node installer (Linux and macOS): downloads guard-node for this machine from Guard, checks it against the
# signed sha256 list, and installs it as a service (systemd or launchd).
#   curl -fsSL https://guard.vall.fyi/node/install.sh | sudo GUARD_ENROLL_TOKEN=get_… GUARD_NODE_NAME=office-1 sh
#   … | sudo GUARD_ENROLL_TOKEN=get_… GUARD_NODE_RAW=1 sh     # also allow SYN and UDP scans (CAP_NET_RAW for nmap)
# Optional: GUARD_NODE_PERSPECTIVE, GUARD_NODE_AUTOUPDATE=0, HTTPS_PROXY. Needs root. Re-run it to reinstall or update.
set -eu
GUARD_URL=${GUARD_URL:-https://guard.vall.fyi}
export GUARD_URL
die() { echo "guard-node: $*" >&2; exit 1; }
[ "$(id -u)" = 0 ] || die "run it as root: curl -fsSL $GUARD_URL/node/install.sh | sudo GUARD_ENROLL_TOKEN=… sh"
case "$(uname -s)" in Linux) os=linux ;; Darwin) os=darwin ;; *) die "unsupported system $(uname -s): see $GUARD_URL/node/download" ;; esac
case "$(uname -m)" in x86_64|amd64) arch=amd64 ;; aarch64|arm64) arch=arm64 ;; armv7*|armv8l) arch=armv7 ;; *) die "unsupported CPU $(uname -m)" ;; esac
[ "$os" = darwin ] && [ "$arch" = armv7 ] && die "unsupported CPU"
if command -v curl >/dev/null 2>&1; then get() { curl -fsSL "$1" -o "$2"; }; else get() { wget -qO "$2" "$1"; }; fi
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
get "$GUARD_URL/node/download/$os-$arch" "$tmp/guard-node"
get "$GUARD_URL/node/download/SHA256SUMS" "$tmp/SHA256SUMS"
get "$GUARD_URL/node/download/SHA256SUMS.minisig" "$tmp/SHA256SUMS.minisig"
want=$(awk -v f="guard-node-$os-$arch" '$2 == f { print $1 }' "$tmp/SHA256SUMS")
if command -v sha256sum >/dev/null 2>&1; then got=$(sha256sum "$tmp/guard-node" | cut -d' ' -f1); else got=$(shasum -a 256 "$tmp/guard-node" | cut -d' ' -f1); fi
[ -n "$want" ] && [ "$want" = "$got" ] || die "the download doesn't match SHA256SUMS"
chmod 755 "$tmp/guard-node"
# The binary checks the list's signature with the public key built into it (and minisign can too: see guard-node pubkey).
"$tmp/guard-node" verify "$tmp/SHA256SUMS" "$tmp/SHA256SUMS.minisig" >/dev/null || die "SHA256SUMS isn't signed by Guard's release key"
flags=""
[ "${GUARD_NODE_RAW:-0}" = 1 ] && flags="$flags --raw"
[ "${GUARD_NODE_AUTOUPDATE:-1}" = 0 ] && flags="$flags --no-autoupdate"
# shellcheck disable=SC2086
"$tmp/guard-node" install $flags
