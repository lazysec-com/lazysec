"""Memory and speed of the built worker with the real modules. In a container: bench.py PROGRAM MODULES [block]; with block it needs --privileged"""
import json, os, random, subprocess, sys, time, urllib.request
random.seed(1); os.makedirs('/var/log/nginx', exist_ok=True); os.makedirs('/etc/lazysec', exist_ok=True); log = '/var/log/nginx/access.log'; open(log, 'w').close()
block = sys.argv[3:] == ['block']
open('/etc/lazysec/config.toml', 'w').write('modules = ["nginx"]\n' + ('blocking = true\n' if block else ''))
key = subprocess.run([sys.argv[1], 'key', 'add', 'x', '--read'], check=True, capture_output=True, text=True).stdout.split()[0]
p = subprocess.Popen([sys.argv[1], 'run', '--modules', sys.argv[2]], stdout=subprocess.DEVNULL)
def status(): return json.load(urllib.request.urlopen(urllib.request.Request('http://127.0.0.1:9119/v1/status', headers={'Authorization': 'Bearer ' + key})))
def mem(field='VmRSS'): return next(int(l.split()[1]) // 1024 for l in open(f'/proc/{p.pid}/status') if l.startswith(field))
def cpu(): v = open(f'/proc/{p.pid}/stat').read().rsplit(')', 1)[1].split(); return (int(v[11]) + int(v[12])) / 100
bad = ['/.env', '/.git/config', '/wp-login.php', '/xmlrpc.php', '/redfish/v1/', '/actuator/health', '/old-page'] + (['/vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php'] if block else [])  # blocked at the first request
def lines(n, attacks):
    out = []
    for _ in range(n):
        a = random.random() < attacks
        path = random.choice(bad) + '?x=' + str(random.randrange(10**6)) if a else f'/shop/item-{random.randrange(9999)}?ref={random.randrange(10**9)}'
        out.append(f'{random.randrange(11, 99)}.{random.randrange(255)}.{random.randrange(255)}.{random.randrange(255)} - - [01/Jan/2027:03:00:00 +0000] "GET {path} HTTP/1.1" {404 if a else 200} {random.randrange(50000)} "https://example.com/" "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0.0.0 Safari/537.36"\n')
    return ''.join(out)
time.sleep(3); r = {'idle MB': mem()}
c, t = cpu(), time.time()
for chunk in [lines(100, .05) for _ in range(100)]:
    with open(log, 'a') as f: f.write(chunk)
    time.sleep(.1)
r['1000/s MB'] = mem(); r['1000/s cpu %'] = round((cpu() - c) / (time.time() - t) * 100, 1)
for name, share in (('5% attacks', .05), ('all attacks', 1)):
    time.sleep(1); start = status()['lines']; big = lines(50000, share); n = 4
    with open(log, 'a') as f:
        for _ in range(n): f.write(big)
    t = time.time(); slow = 0
    while True:
        a = time.time(); s = status(); slow = max(slow, time.time() - a)
        if s['lines'] - start >= 50000 * n or time.time() - t > 40: break
        time.sleep(.05)
    r[f'lines/s, {name}'] = round((s['lines'] - start) / (time.time() - t)); r[f'slowest answer ms, {name}'] = round(slow * 1000)
r['peak MB'] = mem('VmHWM'); time.sleep(8); r['after MB'] = mem(); r['history MB'] = os.path.getsize('/var/lib/lazysec/lazysec.db') // 10**6
if block: r['blocked'] = len(json.load(urllib.request.urlopen(urllib.request.Request('http://127.0.0.1:9119/v1/blocks', headers={'Authorization': 'Bearer ' + key})))); r['in firewall'] = subprocess.run(['nft', 'list', 'set', 'inet', 'lazysec', 'blocked4'], capture_output=True, text=True).stdout.count('timeout ')
print(json.dumps(r, indent=1)); p.kill()
