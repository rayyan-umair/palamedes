#!/usr/bin/env python3
# ─────────────────────────────────────────────────────────────────────────────
#  Palamedes (codename OSIA) · Intent-Behaviour Divergence for the endpoint
#
#  File:         tools/gui-demo/record.py
#  Description:  Records a real session from a running `palamedes demo` into
#                session.json for the standalone GUI demo: initial snapshots,
#                the live event stream with its timing, three injected
#                scenarios, the final finding details, case files, coverage,
#                baseline, health and settings. Usage:
#                    palamedes demo --no-open --every 0 > demo.log 2>&1 &
#                    python3 tools/gui-demo/record.py demo.log tools/gui-demo/session.json
#  Author:       Rayyan Umair
#  Copyright:    © 2026 Rayyan Umair. All rights reserved.
# ─────────────────────────────────────────────────────────────────────────────
"""Record a Palamedes demo session for the standalone GUI demo."""
import json, re, threading, time, urllib.request, http.cookiejar, sys
log = open(sys.argv[1]).read()
url = re.search(r'http://127\.0\.0\.1:7470/\?token=[a-f0-9]+', log).group(0)
base = 'http://127.0.0.1:7470'
cj = http.cookiejar.CookieJar()
op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cj))
op.open(url).read()
def get(p, raw=False):
    b = op.open(base + p).read()
    return b.decode() if raw else json.loads(b)
def post(p, body):
    r = urllib.request.Request(base + p, data=json.dumps(body).encode(), headers={'Content-Type':'application/json','X-Palamedes':'1'})
    return json.loads(op.open(r).read())

rec = {'initial': {k: get(p) for k, p in [('state','/api/state'),('events','/api/events?limit=300'),('findings','/api/findings'),
        ('questions','/api/questions'),('actions','/api/actions'),('tasks','/api/tasks')]}, 'timeline': [], 'injections': []}
t0 = time.time()
rec['start'] = rec['initial']['state']['started']
rec['recorded_at'] = time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())
stop = False
def sse():
    resp = op.open(base + '/api/stream')
    typ = None
    for line in resp:
        if stop: break
        line = line.decode().rstrip('\n')
        if line.startswith('event: '): typ = line[7:]
        elif line.startswith('data: ') and typ:
            rec['timeline'].append({'t': int((time.time()-t0)*1000), 'type': typ, 'data': json.loads(line[6:])})
            typ = None
threading.Thread(target=sse, daemon=True).start()
plan = [(15,'mal-01-pdf-dropper'),(60,'ben-04-admin-triage'),(100,'mal-10-lsass-minidump')]
end = 145
for at, sc in plan:
    time.sleep(max(0, at - (time.time()-t0)))
    post('/api/demo/inject', {'id': sc})
    rec['injections'].append({'t': int((time.time()-t0)*1000), 'id': sc})
    print('injected', sc, flush=True)
time.sleep(max(0, end - (time.time()-t0)))
stop = True
fs = get('/api/findings')
rec['final'] = {'details': {f['id']: get('/api/findings/' + f['id']) for f in fs},
    'evidence': get('/api/evidence'), 'privacy': get('/api/privacy'), 'rules': get('/api/rules'),
    'scenarios': get('/api/demo/scenarios'), 'report': get('/api/report', raw=True),
    'coverage': get('/api/coverage'), 'baseline': get('/api/baseline'), 'health': get('/api/health'),
    'settings': get('/api/settings'), 'allow': get('/api/allow'),
    'cases': {f['id']: get('/api/findings/' + f['id'] + '/case', raw=True) for f in fs}}
json.dump(rec, open(sys.argv[2], 'w'))
print('messages', len(rec['timeline']), 'findings', len(fs))
