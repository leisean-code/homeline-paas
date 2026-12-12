#!/bin/sh
# homeline PaaS entry: Mihomo hot-standby pools (JP/KR/US/GB/HK/TW/SG/NL/RU/TH/AU/RO) + Xray VLESS+WS entry.
# Env: PORT (platform), UUID_JP, UUID_KR, UUID_US, UUID_GB, UUID_HK, UUID_TW, UUID_SG, UUID_NL, UUID_RU, UUID_TH, UUID_AU, UUID_RO, WS_PATH (default /homeline)
set -e
cd /app
mkdir -p logs
PORT="${PORT:-10000}"
WS_PATH="${WS_PATH:-/homeline}"
if [ -z "$UUID_JP" ] || [ -z "$UUID_KR" ] || [ -z "$UUID_US" ] || [ -z "$UUID_GB" ] || [ -z "$UUID_HK" ] || [ -z "$UUID_TW" ] || [ -z "$UUID_SG" ] || [ -z "$UUID_NL" ] || [ -z "$UUID_RU" ] || [ -z "$UUID_TH" ] || [ -z "$UUID_AU" ] || [ -z "$UUID_RO" ]; then
  echo "UUID_JP/UUID_KR/UUID_US/UUID_GB/UUID_HK/UUID_TW/UUID_SG/UUID_NL/UUID_RU/UUID_TH/UUID_AU/UUID_RO env vars are required" >&2
  exit 1
fi
cat > xray.json <<EOF
{
  "log": {"loglevel": "warning"},
  "inbounds": [{
    "listen": "0.0.0.0", "port": $PORT, "protocol": "vless",
    "settings": {"clients": [
      {"id": "$UUID_JP", "email": "jp@homeline"},
      {"id": "$UUID_KR", "email": "kr@homeline"},
      {"id": "$UUID_US", "email": "us@homeline"},
      {"id": "$UUID_GB", "email": "gb@homeline"},
      {"id": "$UUID_HK", "email": "hk@homeline"},
      {"id": "$UUID_TW", "email": "tw@homeline"},
      {"id": "$UUID_SG", "email": "sg@homeline"},
      {"id": "$UUID_NL", "email": "nl@homeline"},
      {"id": "$UUID_RU", "email": "ru@homeline"},
      {"id": "$UUID_TH", "email": "th@homeline"},
      {"id": "$UUID_AU", "email": "au@homeline"},
      {"id": "$UUID_RO", "email": "ro@homeline"}
    ], "decryption": "none"},
    "streamSettings": {"network": "ws", "wsSettings": {"path": "$WS_PATH"}}
  }],
  "outbounds": [
    {"tag": "jp-out", "protocol": "socks", "settings": {"servers": [{"address": "127.0.0.1", "port": 12081}]}},
    {"tag": "kr-out", "protocol": "socks", "settings": {"servers": [{"address": "127.0.0.1", "port": 12082}]}},
    {"tag": "us-out", "protocol": "socks", "settings": {"servers": [{"address": "127.0.0.1", "port": 12083}]}},
    {"tag": "gb-out", "protocol": "socks", "settings": {"servers": [{"address": "127.0.0.1", "port": 12084}]}},
    {"tag": "hk-out", "protocol": "socks", "settings": {"servers": [{"address": "127.0.0.1", "port": 12085}]}},
    {"tag": "tw-out", "protocol": "socks", "settings": {"servers": [{"address": "127.0.0.1", "port": 12086}]}},
    {"tag": "sg-out", "protocol": "socks", "settings": {"servers": [{"address": "127.0.0.1", "port": 12087}]}},
    {"tag": "nl-out", "protocol": "socks", "settings": {"servers": [{"address": "127.0.0.1", "port": 12088}]}},
    {"tag": "ru-out", "protocol": "socks", "settings": {"servers": [{"address": "127.0.0.1", "port": 12089}]}},
    {"tag": "th-out", "protocol": "socks", "settings": {"servers": [{"address": "127.0.0.1", "port": 12090}]}},
    {"tag": "au-out", "protocol": "socks", "settings": {"servers": [{"address": "127.0.0.1", "port": 12091}]}},
    {"tag": "ro-out", "protocol": "socks", "settings": {"servers": [{"address": "127.0.0.1", "port": 12092}]}},
    {"tag": "block", "protocol": "blackhole"}
  ],
  "routing": {"rules": [
    {"type": "field", "user": ["jp@homeline"], "outboundTag": "jp-out"},
    {"type": "field", "user": ["kr@homeline"], "outboundTag": "kr-out"},
    {"type": "field", "user": ["us@homeline"], "outboundTag": "us-out"},
    {"type": "field", "user": ["gb@homeline"], "outboundTag": "gb-out"},
    {"type": "field", "user": ["hk@homeline"], "outboundTag": "hk-out"},
    {"type": "field", "user": ["tw@homeline"], "outboundTag": "tw-out"},
    {"type": "field", "user": ["sg@homeline"], "outboundTag": "sg-out"},
    {"type": "field", "user": ["nl@homeline"], "outboundTag": "nl-out"},
    {"type": "field", "user": ["ru@homeline"], "outboundTag": "ru-out"},
    {"type": "field", "user": ["th@homeline"], "outboundTag": "th-out"},
    {"type": "field", "user": ["au@homeline"], "outboundTag": "au-out"},
    {"type": "field", "user": ["ro@homeline"], "outboundTag": "ro-out"},
    {"type": "field", "network": "tcp,udp", "outboundTag": "block"}
  ]}
}
EOF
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
  - name: in-US
    type: socks
    listen: 127.0.0.1
    port: 12083
    proxy: REJECT
  - name: in-GB
    type: socks
    listen: 127.0.0.1
    port: 12084
    proxy: REJECT
  - name: in-HK
    type: socks
    listen: 127.0.0.1
    port: 12085
    proxy: REJECT
  - name: in-TW
    type: socks
    listen: 127.0.0.1
    port: 12086
    proxy: REJECT
  - name: in-SG
    type: socks
    listen: 127.0.0.1
    port: 12087
    proxy: REJECT
  - name: in-NL
    type: socks
    listen: 127.0.0.1
    port: 12088
    proxy: REJECT
  - name: in-RU
    type: socks
    listen: 127.0.0.1
    port: 12089
    proxy: REJECT
  - name: in-TH
    type: socks
    listen: 127.0.0.1
    port: 12090
    proxy: REJECT
  - name: in-AU
    type: socks
    listen: 127.0.0.1
    port: 12091
    proxy: REJECT
  - name: in-RO
    type: socks
    listen: 127.0.0.1
    port: 12092
    proxy: REJECT
proxies: []
rules:
  - MATCH,REJECT
YAML
fi
./bin/mihomo.bin -d /app -f config.yaml > logs/mihomo.log 2>&1 &
python3 refresh.py --loop > logs/refresh-stdout.log 2>&1 &
exec ./bin/xray run -c xray.json
