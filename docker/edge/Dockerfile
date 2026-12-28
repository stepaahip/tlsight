# edge: HAProxy in front of web (architecture, "Overview"). Official Alpine image, pinned by digest;
# runs as the image user `haproxy`, given by number (UID/GID 99). Compose adds read_only,
# cap_drop ALL, no-new-privileges. Listens on 8080 (no privileged port, no capability needed).
FROM haproxy:3.4-alpine@sha256:eb760ad68bff4bef110822057c299adf13919dcf21bcd4883e16516e8c7f9388

USER root
# OS security updates on top of the pinned base.
RUN apk upgrade --no-cache
COPY --chown=root:root --chmod=0444 docker/edge/haproxy.cfg /usr/local/etc/haproxy/haproxy.cfg
USER 99:99

EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD ["wget", "-q", "-O", "/dev/null", "http://127.0.0.1:8080/edge-health"]

ARG GIT_COMMIT=""
ARG BUILD_DATE=""
LABEL org.opencontainers.image.title="tlsight-edge" \
      org.opencontainers.image.source="https://github.com/stepaahip/tlsight" \
      org.opencontainers.image.revision="${GIT_COMMIT}" \
      org.opencontainers.image.created="${BUILD_DATE}" \
      org.opencontainers.image.licenses="MIT"
