# SPIRE v1.16.0 binaries on Alpine, so the setup steps can use a shell.
FROM ghcr.io/spiffe/spire-server:1.17.0@sha256:1bce841998c45ed3a826056f4d388aa3efa51bd199a5ccf783d337c75ffa2778 AS server
FROM ghcr.io/spiffe/spire-agent:1.16.1@sha256:9b3cc5ecf69dfb4ae942a5910614600d5ec6aff4a86e1eb71662949bf9a80c7a AS agent

FROM alpine:3.25@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e
RUN apk add --no-cache jq \
 && adduser -D -u 1001 agent-a \
 && adduser -D -u 1002 agent-b \
 && adduser -D -u 1003 agent-z \
 && adduser -D -u 1004 gateway
COPY --from=server /opt/spire/bin/spire-server /usr/local/bin/spire-server
COPY --from=agent /opt/spire/bin/spire-agent /usr/local/bin/spire-agent
