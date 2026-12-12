FROM alpine:3.20
RUN apk add --no-cache python3 curl ca-certificates unzip \
 && mkdir -p /app/bin /app/logs \
 && curl -fsSL -o /tmp/mihomo.gz https://github.com/MetaCubeX/mihomo/releases/download/v1.19.34/mihomo-linux-amd64-v1.19.34.gz \
 && gunzip -c /tmp/mihomo.gz > /app/bin/mihomo.bin \
 && curl -fsSL -o /tmp/xray.zip https://github.com/XTLS/Xray-core/releases/download/v26.11.9/Xray-linux-64.zip \
 && unzip -o /tmp/xray.zip xray -d /app/bin/ \
 && chmod +x /app/bin/mihomo.bin /app/bin/xray \
 && rm -f /tmp/mihomo.gz /tmp/xray.zip
COPY app/refresh.py /app/refresh.py
COPY entrypoint.sh /app/entrypoint.sh
RUN chmod +x /app/entrypoint.sh
WORKDIR /app
CMD ["/app/entrypoint.sh"]
