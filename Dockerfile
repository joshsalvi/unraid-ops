FROM node:22-alpine AS assets
RUN npm i --prefix /a --no-audit --no-fund chart.js@4 marked@15 >/dev/null

FROM python:3.13-alpine
RUN apk add --no-cache docker-cli tzdata util-linux
COPY app/unraid_ops.py app/settings.py /app/
COPY ui/ /app/ui/
COPY host/ /app/host/
COPY --from=assets /a/node_modules/chart.js/dist/chart.umd.min.js /app/ui/static/vendor/chart.umd.min.js
COPY --from=assets /a/node_modules/marked/lib/marked.umd.js       /app/ui/static/vendor/marked.min.js
COPY crontab /etc/crontabs/root
COPY entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh /app/unraid_ops.py /app/host/*.sh
ARG VERSION=dev
LABEL org.opencontainers.image.title="unraid-ops" org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.source="https://github.com/joshsalvi/unraid-ops" org.opencontainers.image.licenses="MIT"
ENV OUT_DIR=/reports STATE_DIR=/state HOST_ROOT=/host UI_PORT=8484 PYTHONUNBUFFERED=1
EXPOSE 8484
HEALTHCHECK --interval=60s --timeout=5s --start-period=30s CMD python3 -c "import urllib.request,os;urllib.request.urlopen('http://127.0.0.1:'+os.environ.get('UI_PORT','8484')+'/healthz',timeout=4)" || [ "$UI_ENABLED" = "false" ]
ENTRYPOINT ["/entrypoint.sh"]
