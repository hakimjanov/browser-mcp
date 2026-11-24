# Real Chrome on a virtual display, driven by Playwright MCP, with a noVNC live view.
FROM node:22-bookworm-slim

ARG PLAYWRIGHT_MCP_VERSION=0.0.86

ENV DEBIAN_FRONTEND=noninteractive \
    DISPLAY=:99 \
    LANG=C.UTF-8

RUN apt-get update && apt-get install -y --no-install-recommends \
        ca-certificates curl supervisor \
        xvfb x11vnc novnc websockify openbox \
        fonts-liberation fonts-noto-core fonts-noto-color-emoji \
    && rm -rf /var/lib/apt/lists/*

# Playwright MCP plus Google Chrome (stable channel) and its system libraries.
RUN npm install -g @playwright/mcp@${PLAYWRIGHT_MCP_VERSION} \
    && node "$(npm root -g)/@playwright/mcp/node_modules/playwright/cli.js" install --with-deps chrome \
    && npm cache clean --force \
    && rm -rf /var/lib/apt/lists/*

COPY docker/supervisord.conf docker/openbox-rc.xml /etc/browser-mcp/
COPY docker/entrypoint.sh docker/start-mcp.sh /usr/local/bin/
RUN chmod 755 /usr/local/bin/entrypoint.sh /usr/local/bin/start-mcp.sh \
    && mkdir -p /data && chown node:node /data

# Everything runs as an unprivileged user; Chrome keeps its own sandbox on.
USER node
WORKDIR /home/node
VOLUME /data

# 8931: MCP (Streamable HTTP at /mcp).  6080: live view (noVNC).
EXPOSE 8931 6080

ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
