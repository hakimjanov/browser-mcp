# Real Chrome on a virtual display, driven by Playwright MCP, with a KasmVNC live view.
FROM node:22-bookworm-slim

ARG PLAYWRIGHT_MCP_VERSION=0.0.86
ARG KASMVNC_VERSION=1.5.2

ENV DEBIAN_FRONTEND=noninteractive \
    DISPLAY=:99 \
    LANG=C.UTF-8

# KasmVNC is the X server the browser draws on and serves the live view over
# the web, with touch, an on-screen keyboard and resizing to the viewer's screen.
RUN apt-get update && apt-get install -y --no-install-recommends \
        ca-certificates curl supervisor openbox x11-xserver-utils \
        fonts-liberation fonts-noto-core fonts-noto-color-emoji \
    && curl -fsSL -o /tmp/kasmvnc.deb \
        "https://github.com/kasmtech/KasmVNC/releases/download/v${KASMVNC_VERSION}/kasmvncserver_debian_bookworm_${KASMVNC_VERSION}_$(dpkg --print-architecture).deb" \
    && apt-get install -y --no-install-recommends /tmp/kasmvnc.deb \
    && rm -f /tmp/kasmvnc.deb \
    && rm -rf /var/lib/apt/lists/*

# Playwright MCP plus Google Chrome (stable channel) and its system libraries.
RUN npm install -g @playwright/mcp@${PLAYWRIGHT_MCP_VERSION} \
    && node "$(npm root -g)/@playwright/mcp/node_modules/playwright/cli.js" install --with-deps chrome \
    && npm cache clean --force \
    && rm -rf /var/lib/apt/lists/*

COPY docker/supervisord.conf docker/openbox-rc.xml /etc/browser-mcp/
COPY docker/entrypoint.sh docker/start-mcp.sh docker/reset-screen.sh /usr/local/bin/
RUN chmod 755 /usr/local/bin/entrypoint.sh /usr/local/bin/start-mcp.sh /usr/local/bin/reset-screen.sh \
    && mkdir -p /data && chown node:node /data

# Everything runs as an unprivileged user; Chrome keeps its own sandbox on.
USER node
WORKDIR /home/node
VOLUME /data

# 8931: MCP (Streamable HTTP at /mcp).  6080: live view (KasmVNC web client).
EXPOSE 8931 6080

ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
