#!/bin/sh
# homeline PaaS entry: Mihomo hot-standby pools (JP/KR) + Xray VLESS+WS entry.
# Env: PORT (platform), UUID_JP, UUID_KR, WS_PATH (default /homeline)
set -e
cd /app
mkdir -p logs
PORT="${PORT:-10000}"
WS_PATH="${WS_PATH:-/homeline}"
if [ -z "$UUID_JP" ] || [ -z "$UUID_KR" ]; then
  echo "UUID_JP and UUID_KR env vars are required" >&2
  exit 1
fi
cat > xray.json <<EOF
{
  "log": {"loglevel": "warning"},
  "inbounds": [{
    "listen": "0.0.0.0", "port": $PORT, "protocol": "vless",
    "settings": {"clients": [
      {"id": "$UUID_JP", "email": "jp@homeline"},
      {"id": "$UUID_KR", "email": "kr@homeline"}
    ], "decryption": "none"},
    "streamSettings": {"network": "ws", "wsSettings": {"path": "$WS_PATH"}}
  }],
  "outbounds": [
    {"tag": "jp-out", "protocol": "socks", "settings": {"servers": [{"address": "127.0.0.1", "port": 12081}]}},
    {"tag": "kr-out", "protocol": "socks", "settings": {"servers": [{"address": "127.0.0.1", "port": 12082}]}},
    {"tag": "block", "protocol": "blackhole"}
  ],
  "routing": {"rules": [
    {"type": "field", "user": ["jp@homeline"], "outboundTag": "jp-out"},
    {"type": "field", "user": ["kr@homeline"], "outboundTag": "kr-out"},
    {"type": "field", "network": "tcp,udp", "outboundTag": "block"}
  ]}
}
EOF
# first refresh builds config.yaml (probe validates exits); run in background
# so the entry port opens immediately, pools fill in within a minute or two.
if [ ! -f config.yaml ]; then
  cat > config.yaml <<'YAML'
allow-lan: false
bind-address: 127.0.0.1
mode: rule
log-level: warning
external-controller: 127.0.0.1:19090
listeners:
  - name: in-JP
    type: socks
    listen: 127.0.0.1
    port: 12081
    proxy: REJECT
  - name: in-KR
    type: socks
    listen: 127.0.0.1
    port: 12082
    proxy: REJECT
proxies: []
rules:
  - MATCH,REJECT
YAML
fi
./bin/mihomo.bin -d /app -f config.yaml > logs/mihomo.log 2>&1 &
python3 refresh.py --loop > logs/refresh-stdout.log 2>&1 &
exec ./bin/xray run -c xray.json
