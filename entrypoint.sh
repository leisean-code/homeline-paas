#!/bin/sh
# homeline PaaS entry: Mihomo hot-standby pools (JP/KR/US/GB/HK/TW/SG/NL/RU/TH/AU/RO) + Xray VLESS+WS entry.
# Env: PORT (platform), UUID_JP..UUID_RO, WS_PATH (default /homeline).
# Optional pinned entries: UUID_JP_PIN..UUID_RO_PIN (one per country, fail-closed).
# Pinned SOCKS listeners: 12181-12192 (refresh.py keeps the pin per country).
set -e
cd /app
mkdir -p logs
PORT="${PORT:-10000}"
WS_PATH="${WS_PATH:-/homeline}"
python3 - <<'PYEOF'
import os, json, sys
countries = ['JP', 'KR', 'US', 'GB', 'HK', 'TW', 'SG', 'NL', 'RU', 'TH', 'AU', 'RO']
ports = {cc: 12081 + i for i, cc in enumerate(countries)}
pin_ports = {cc: 12181 + i for i, cc in enumerate(countries)}
port = int(os.environ.get('PORT', '10000'))
ws = os.environ.get('WS_PATH', '/homeline')
clients, outbounds, rules = [], [], []
for cc in countries:
    uuid = os.environ.get('UUID_' + cc)
    if not uuid:
        sys.stderr.write('UUID_%s env var is required\n' % cc)
        sys.exit(1)
    lc = cc.lower()
    clients.append({'id': uuid, 'email': lc + '@homeline'})
    outbounds.append({'tag': lc + '-out', 'protocol': 'socks',
                      'settings': {'servers': [{'address': '127.0.0.1', 'port': ports[cc]}]}})
    rules.append({'type': 'field', 'user': [lc + '@homeline'], 'outboundTag': lc + '-out'})
    pin_uuid = os.environ.get('UUID_' + cc + '_PIN')
    if pin_uuid:
        clients.append({'id': pin_uuid, 'email': lc + '-pin@homeline'})
        outbounds.append({'tag': lc + '-pin-out', 'protocol': 'socks',
                          'settings': {'servers': [{'address': '127.0.0.1', 'port': pin_ports[cc]}]}})
        rules.append({'type': 'field', 'user': [lc + '-pin@homeline'], 'outboundTag': lc + '-pin-out'})
outbounds.append({'tag': 'block', 'protocol': 'blackhole'})
rules.append({'type': 'field', 'network': 'tcp,udp', 'outboundTag': 'block'})
cfg = {'log': {'loglevel': 'warning'},
       'inbounds': [{'listen': '0.0.0.0', 'port': port, 'protocol': 'vless',
                     'settings': {'clients': clients, 'decryption': 'none'},
                     'streamSettings': {'network': 'ws', 'wsSettings': {'path': ws}}}],
       'outbounds': outbounds,
       'routing': {'rules': rules}}
open('xray.json', 'w').write(json.dumps(cfg, indent=2))
print('xray.json written: %d clients' % len(clients), flush=True)
PYEOF
# first refresh builds config.yaml (probe validates exits); run in background
# so the entry port opens immediately, pools fill in within a minute or two.
if [ ! -f config.yaml ]; then
  python3 - <<'PYEOF'
countries = ['JP', 'KR', 'US', 'GB', 'HK', 'TW', 'SG', 'NL', 'RU', 'TH', 'AU', 'RO']
lines = ["allow-lan: false", "bind-address: 127.0.0.1", "mode: rule",
         "log-level: warning", "external-controller: 127.0.0.1:19090", "listeners:"]
for i, cc in enumerate(countries):
    lines += ["  - name: in-%s" % cc, "    type: socks", "    listen: 127.0.0.1",
              "    port: %d" % (12081 + i), "    proxy: REJECT",
              "  - name: in-%s-pin" % cc, "    type: socks", "    listen: 127.0.0.1",
              "    port: %d" % (12181 + i), "    proxy: REJECT"]
lines += ["proxies: []", "rules:", "  - MATCH,REJECT"]
open('config.yaml', 'w').write("\n".join(lines) + "\n")
print('placeholder config.yaml written', flush=True)
PYEOF
fi
./bin/mihomo.bin -d /app -f config.yaml > logs/mihomo.log 2>&1 &
# refresh logs go to stdout (visible in Railway logs) as well as the file
python3 -u refresh.py --loop 2>&1 | tee logs/refresh-stdout.log &
exec ./bin/xray run -c xray.json
