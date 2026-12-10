# guard-node container: the release binary + nmap (pinned) + CA certificates on Alpine, running as a non-root user.
# Built by .github/workflows/release.yml from the binaries in dist/ (sh scripts/build.sh dist, then docker build .),
# so the image carries the same signed binary as the release.
#   docker run -d --name guard-node --restart unless-stopped -v guard-node:/var/lib/guard-node \
#     --cap-drop ALL --cap-add NET_RAW --read-only --tmpfs /tmp \
#     -e GUARD_ENROLL_TOKEN=get_… -e GUARD_NODE_NAME=office-1 ghcr.io/vall-fyi/guard-node
# Raw sockets (SYN and UDP scans): `nmap-raw` is nmap with cap_net_raw as a file capability; the node uses it when
# CAP_NET_RAW is in the container's bounding set (the only capability it needs). With --cap-drop ALL alone it scans with
# TCP connect. Nothing but the state volume (and /tmp) is written, so --read-only works.
FROM alpine:3.22.5
RUN apk add --no-cache nmap=7.97-r0 nmap-scripts=7.97-r0 ca-certificates \
 && apk add --no-cache --virtual .setcap libcap-setcap \
 && cp /usr/bin/nmap /usr/bin/nmap-raw && setcap cap_net_raw+eip /usr/bin/nmap-raw \
 && apk del .setcap \
 && adduser -D -H -u 10001 -s /sbin/nologin guard-node \
 && mkdir -p /var/lib/guard-node && chown guard-node:guard-node /var/lib/guard-node && chmod 700 /var/lib/guard-node
ARG TARGETARCH
ARG TARGETVARIANT
COPY --chmod=755 dist/guard-node-linux-${TARGETARCH}${TARGETVARIANT} /usr/local/bin/guard-node
# The image is the update unit: pull a new tag instead of the node replacing its own binary.
ENV GUARD_STATE_DIR=/var/lib/guard-node GUARD_NODE_AUTOUPDATE=0
USER 10001:10001
VOLUME /var/lib/guard-node
ENTRYPOINT ["/usr/local/bin/guard-node"]
