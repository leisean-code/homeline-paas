#!/usr/bin/env python3
# homeline refresh: fetch VPNGate candidates, validate JP/KR/US/GB/HK/TW/SG/NL/RU/TH/AU/RO residential exits
# through a temporary Mihomo probe instance, regenerate main config, reload.
import csv, base64, re, os, sys, json, time, socket, subprocess, concurrent.futures, urllib.request

BASE = os.environ.get('HOMELINE_BASE','/app')
os.chdir(BASE)

def log(msg):
    line = time.strftime('%Y-%m-%d %H:%M:%S') + ' ' + msg
    print(line, flush=True)
    try:
        with open(os.path.join(BASE, 'logs/refresh.log'), 'a') as f:
            f.write(line + '\n')
    except Exception:
        pass

def run(cmd, timeout=60):
    p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True)
    try:
        out, err = p.communicate(timeout=timeout)
    except Exception:
        p.kill(); out, err = '', 'timeout'
    return p.returncode, out, err

def fetch_csv():
    rc, out, err = run(['curl', '-m', '60', '-s', 'https://www.vpngate.net/api/iphone/', '-o', 'vpngate.csv.new'], 70)
    if rc == 0 and os.path.getsize('vpngate.csv.new') > 100000:
        os.rename('vpngate.csv.new', 'vpngate.csv')
        log('fetched vpngate.csv %d bytes' % os.path.getsize('vpngate.csv'))
    else:
        log('fetch failed rc=%s, using cached csv' % rc)

def candidates(cc):
    rows = list(csv.DictReader([l for l in open('vpngate.csv') if not l.startswith('*')]))
    out = []
    for r in rows:
        if r['CountryShort'] != cc: continue
        if r['#HostName'].startswith('public-vpn'): continue
        if 'SoftEther' in r['Operator'] or 'Daiyuu' in r['Operator']: continue
        try:
            cfg = base64.b64decode(r['OpenVPN_ConfigData_Base64']).decode(errors='ignore')
        except Exception:
            continue
        if not re.search(r'^proto tcp', cfg, re.M): continue
        m = re.search(r'^remote (\S+) (\d+)', cfg, re.M)
        if not m: continue
        r['_cfg'] = cfg; r['_remote'] = (m.group(1), int(m.group(2)))
        out.append(r)
    out.sort(key=lambda x: int(x['Ping']) if x['Ping'].isdigit() else 9999)
    return out[:36]

def tcp_latency(r):
    host, port = r['_remote']
    t0 = time.time()
    try:
        s = socket.create_connection((host, port), timeout=5)
        s.close()
        return (time.time() - t0) * 1000.0
    except Exception:
        return 99999.0

def block(cfg, tag):
    m = re.search(r'<%s>(.*?)</%s>' % (tag, tag), cfg, re.S)
    return m.group(1).strip() if m else ''

def ind(s):
    return '\n'.join('      ' + l for l in s.splitlines())

def proxy_yaml(name, r):
    cfg = r['_cfg']
    cipher = re.search(r'^cipher (\S+)', cfg, re.M).group(1)
    auth = re.search(r'^auth (\S+)', cfg, re.M).group(1)
    return """  - name: %s
    type: openvpn
    server: %s
    port: %d
    proto: tcp
    cipher: %s
    auth: %s
    username: vpn
    password: vpn
    handshake-timeout: 12
    remote-dns-resolve: true
    dns: [1.1.1.1, 8.8.8.8]
    ca: |
%s
    cert: |
%s
    key: |
%s""" % (name, r['_remote'][0], r['_remote'][1], cipher, auth,
           ind(block(cfg, 'ca')), ind(block(cfg, 'cert')), ind(block(cfg, 'key')))

def probe(pool):
    proxies, listeners, meta = [], [], []
    port = 13100
    for cc, r in pool:
        name = 'probe-%s-%s' % (cc, r['#HostName'])
        proxies.append(proxy_yaml(name, r))
        listeners.append("  - name: in-%d\n    type: socks\n    listen: 127.0.0.1\n    port: %d\n    proxy: %s" % (port, port, name))
        meta.append((cc, r, port)); port += 1
    yaml = ("allow-lan: false\nbind-address: 127.0.0.1\nmode: rule\nlog-level: warning\n"
            "external-controller: 127.0.0.1:19091\nlisteners:\n" + "\n".join(listeners) +
            "\nproxies:\n" + "\n".join(proxies) + "\nrules:\n  - MATCH,REJECT\n")
    open('probe.yaml', 'w').write(yaml)
    proc = subprocess.Popen(['./bin/mihomo.bin', '-d', '.', '-f', 'probe.yaml'],
                            stdout=open('logs/probe.log', 'w'), stderr=subprocess.STDOUT)
    time.sleep(2)
    def check(item):
        cc, r, p = item
        rc, out, err = run(['curl', '-m', '35', '-s', '--socks5-hostname', '127.0.0.1:%d' % p,
                            'http://ip-api.com/json/?fields=query,countryCode,city,isp,as,hosting'], 40)
        try:
            info = json.loads(out)
        except Exception:
            return (cc, r, None)
        if info.get('countryCode') == cc and info.get('hosting') is False:
            return (cc, r, info)
        log('discard %s %s exit=%s' % (cc, r['#HostName'], out.strip()[:160]))
        return (cc, r, None)
    results = {}
    try:
        with concurrent.futures.ThreadPoolExecutor(8) as ex:
            for cc, r, info in ex.map(check, meta):
                if info:
                    results[(cc, r['#HostName'])] = info
    finally:
        proc.terminate()
        try: proc.wait(timeout=5)
        except Exception: proc.kill()
    return results

def build_main(kept):
    proxies, groups, listeners = [], [], []
    for cc, socks_port in [('JP', 12081), ('KR', 12082), ('US', 12083), ('GB', 12084), ('HK', 12085), ('TW', 12086), ('SG', 12087), ('NL', 12088), ('RU', 12089), ('TH', 12090), ('AU', 12091), ('RO', 12092)]:
        lst = kept.get(cc, [])
        names = []
        for i, (r, info) in enumerate(lst):
            name = '%s-%d' % (cc, i + 1)
            names.append(name)
            proxies.append(proxy_yaml(name, r))
        if len(names) >= 2:
            groups.append("""  - name: %s-pool
    type: url-test
    proxies: [%s]
    url: https://www.google.com/generate_204
    interval: 10
    lazy: false
    expected-status: 204""" % (cc, ', '.join(names[1:])))
            fb = [names[0], '%s-pool' % cc]
        elif len(names) == 1:
            fb = [names[0], 'REJECT']
        else:
            fb = ['REJECT']
        groups.append("""  - name: %s
    type: fallback
    proxies: [%s]
    url: https://www.google.com/generate_204
    interval: 8
    lazy: false
    expected-status: 204""" % (cc, ', '.join(fb)))
        listeners.append("  - name: in-%s\n    type: socks\n    listen: 127.0.0.1\n    port: %d\n    proxy: %s" % (cc, socks_port, cc))
    yaml = ("allow-lan: false\nbind-address: 127.0.0.1\nmode: rule\nlog-level: warning\n"
            "external-controller: 127.0.0.1:19090\nlisteners:\n" + "\n".join(listeners) +
            "\nproxies:\n" + ("\n".join(proxies) if proxies else "  []") +
            "\nproxy-groups:\n" + "\n".join(groups) +
            "\nrules:\n  - MATCH,REJECT\n")
    return yaml

def reload_main():
    try:
        req = urllib.request.Request('http://127.0.0.1:19090/configs?force=true',
            data=json.dumps({'path': os.path.join(BASE, 'config.yaml')}).encode(),
            headers={'Content-Type': 'application/json'}, method='PUT')
        with urllib.request.urlopen(req, timeout=10) as resp:
            log('mihomo reload status %s' % resp.status)
            return True
    except Exception as e:
        log('mihomo reload via controller failed: %s (service restart will pick it up)' % e)
        return False

def refresh_once():
    fetch_csv()
    pool = []
    for cc in ['JP', 'KR', 'US', 'GB', 'HK', 'TW', 'SG', 'NL', 'RU', 'TH', 'AU', 'RO']:
        cands = candidates(cc)
        with concurrent.futures.ThreadPoolExecutor(12) as ex:
            lats = list(ex.map(tcp_latency, cands))
        for r, lat in zip(cands, lats):
            r['_lat'] = lat
        cands = [r for r in cands if r['_lat'] < 9000]
        cands.sort(key=lambda x: x['_lat'])
        log('%s candidates reachable=%d best lat=%.0fms' % (cc, len(cands), cands[0]['_lat'] if cands else -1))
        for r in cands[:14]:
            pool.append((cc, r))
    results = probe(pool)
    kept = {'JP': [], 'KR': [], 'US': [], 'GB': [], 'HK': [], 'TW': [], 'SG': [], 'NL': [], 'RU': [], 'TH': [], 'AU': [], 'RO': []}
    for cc, r in pool:
        info = results.get((cc, r['#HostName']))
        if info and len(kept[cc]) < int(os.environ.get('POOL_SIZE','4')):
            kept[cc].append((r, info))
    log('kept ' + ' '.join('%s=%d' % (c, len(kept[c])) for c in ['JP', 'KR', 'US', 'GB', 'HK', 'TW', 'SG', 'NL', 'RU', 'TH', 'AU', 'RO']))
    if not any(kept.values()) and os.path.exists('config.yaml'):
        log('all empty, keeping previous config')
        return kept
    yaml = build_main(kept)
    open('config.yaml.new', 'w').write(yaml)
    rc, out, err = run(['./bin/mihomo.bin', '-t', '-d', '.', '-f', 'config.yaml.new'], 30)
    if rc != 0:
        log('config test failed: %s %s' % (out[-300:], err[-300:]))
        return kept
    os.rename('config.yaml.new', 'config.yaml')
    state = {'updated_at': time.strftime('%Y-%m-%d %H:%M:%S %z'),
             'counts': {c: len(kept[c]) for c in ['JP', 'KR', 'US', 'GB', 'HK', 'TW', 'SG', 'NL', 'RU', 'TH', 'AU', 'RO']}}
    for cc in ['JP', 'KR', 'US', 'GB', 'HK', 'TW', 'SG', 'NL', 'RU', 'TH', 'AU', 'RO']:
        state[cc] = [{'host': r['#HostName'], 'server_ip': r['IP'], 'lat_ms': round(r['_lat']),
                      'exit': info} for r, info in kept[cc]]
    json.dump(state, open('state.json', 'w'), indent=1, ensure_ascii=False)
    reload_main()
    return kept

if __name__ == '__main__':
    if '--loop' in sys.argv:
        try:
            age = time.time() - os.path.getmtime('state.json')
        except Exception:
            age = 99999
        if age < 600:
            log('loop: state fresh (%.0fs), sleeping' % age)
            time.sleep(900 - age)
        while True:
            try:
                kept = refresh_once()
                interval = 900 if all(len(kept[c]) >= 2 for c in kept) else 180
            except Exception as e:
                log('refresh error: %r' % e)
                interval = 180
            log('sleeping %ds' % interval)
            time.sleep(interval)
    else:
        refresh_once()
