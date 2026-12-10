# guard-node

The scanner node for [Guard](https://guard.vall.fyi), vAll's exposure monitor. You run it where you want to look
from (the internet, an office, a VPN, a VPC); it connects **out** to Guard, receives scan jobs built from your
organization's own targets, runs them and sends the results back. A single static Go binary for Linux, macOS and
Windows, or a container with nmap.

## What it does
- **Light checks**: TCP connect scanning, 19 service validators (HTTP(S), TLS grading, SSH, SMTP, databases, …),
  custom assertions, DNS and certificate-transparency discovery.
- **Deep scans** with nmap when it's installed: SYN and UDP scans when the node may open raw sockets, TCP connect
  otherwise (the node detects which and tells Guard).
- Never sends credentials to the services it checks, never accepts inbound connections.

## How it talks to Guard
Outbound only. The node enrolls once with a single-use `get_…` token (`POST /enroll`) and keeps the `gnd_…` credential
it gets back in its state directory (mode 0600). Then it holds one WebSocket to Guard (`/ws`): Guard pushes jobs, the
node answers with results and heartbeats, reconnecting with backoff. Where WebSockets are blocked it falls back to HTTPS
long polling (`/node/v1/connect`, `/poll`, `/send`). `HTTPS_PROXY` / `NO_PROXY` are honoured. Schedules live in Guard,
so cadence changes need nothing on the node.

## Install
Create an enrollment token in Guard (**Scanners → Enroll a node**), then pick one:

**Container** (amd64, arm64, armv7; runs as a non-root user, works with a read-only root filesystem):
```sh
docker run -d --name guard-node --restart unless-stopped -v guard-node:/var/lib/guard-node \
  --cap-drop ALL --cap-add NET_RAW --read-only --tmpfs /tmp \
  -e GUARD_ENROLL_TOKEN=get_… -e GUARD_NODE_NAME=office-1 ghcr.io/vall-fyi/guard-node
```
`NET_RAW` is the only capability the node uses (the image's `nmap-raw` carries `cap_net_raw` for SYN and UDP scans).
For TCP connect scans only, leave out `--cap-add NET_RAW` and add `--security-opt no-new-privileges`. Update by pulling
a new tag (the container doesn't replace its own binary).

**Linux / macOS** (binary + systemd or launchd service; `GUARD_NODE_RAW=1` allows SYN/UDP scans with nmap):
```sh
curl -fsSL https://guard.vall.fyi/node/install.sh | sudo GUARD_ENROLL_TOKEN=get_… GUARD_NODE_NAME=office-1 sh
```

**Windows** (elevated PowerShell; Windows service):
```powershell
$env:GUARD_ENROLL_TOKEN='get_…'; $env:GUARD_NODE_NAME='office-1'; irm https://guard.vall.fyi/node/install.ps1 | iex
```

**Binary by hand**: download `guard-node-<os>-<arch>` from the
[latest release](https://github.com/vall-fyi/guard-node/releases/latest) (linux amd64/arm64/armv7, darwin
amd64/arm64, windows amd64), verify it (below) and run `guard-node install` or just `guard-node`.

Settings (environment): `GUARD_ENROLL_TOKEN`, `GUARD_URL` (default `https://guard.vall.fyi`), `GUARD_NODE_NAME`
(default: host name), `GUARD_NODE_PERSPECTIVE`, `GUARD_STATE_DIR` (default `/var/lib/guard-node`),
`GUARD_NODE_AUTOUPDATE=0` (turn self-update off), `HTTPS_PROXY`. `guard-node help` lists the commands.

Installed binaries update themselves to the version Guard advertises: they download the build, check the signed
`SHA256SUMS` with the public key compiled in, swap the executable and restart.

## Verify a release
Every release has `SHA256SUMS` signed with [minisign](https://jedisct1.github.io/minisign/) (`SHA256SUMS.minisig`).
The public key is [`minisign.pub`](minisign.pub):
```
RWTLy83WOGZLXlHTpntsYG2kk/6UG5t6BQIObnXkRPYGOwwCbmkVMaXa
```
```sh
minisign -Vm SHA256SUMS -P RWTLy83WOGZLXlHTpntsYG2kk/6UG5t6BQIObnXkRPYGOwwCbmkVMaXa
sha256sum -c --ignore-missing SHA256SUMS
# or, with any guard-node binary you already trust:
guard-node verify SHA256SUMS SHA256SUMS.minisig
```
Binaries and the container also carry GitHub build provenance, and the image is signed with cosign (keyless):
```sh
gh attestation verify guard-node-linux-amd64 --repo vall-fyi/guard-node
cosign verify ghcr.io/vall-fyi/guard-node:<version> \
  --certificate-identity-regexp '^https://github.com/vall-fyi/guard-node/' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

## Build from source
Go (version in `go.mod`):
```sh
go test ./...
sh scripts/build.sh dist        # all six platforms + SHA256SUMS (unsigned)
docker build -t guard-node .    # the container, from dist/
```
Builds are reproducible (CGO off, `-trimpath`, no VCS stamp, empty build id): the same tag and Go version give the
binaries listed in that release's `SHA256SUMS`. A self-built binary reports `version` from `VERSION`; one built with
plain `go build` reports `dev` and never updates itself.

## Releases
`sh scripts/release.sh [patch|minor|major|X.Y.Z]` bumps `VERSION`, tags `vX.Y.Z` and pushes; the
[release workflow](.github/workflows/release.yml) tests, builds, signs, publishes the GitHub Release and
`ghcr.io/vall-fyi/guard-node:<version>` + `:latest` (SBOM, provenance, cosign signature). Guard pins the node version
it advertises, so nodes move to a release once Guard is updated to point at it.

## Security
See [SECURITY.md](SECURITY.md). License: [Apache-2.0](LICENSE). Contributions: [CONTRIBUTING.md](CONTRIBUTING.md).
