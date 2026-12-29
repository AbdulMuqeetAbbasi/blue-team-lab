"""Run Windows events through a real Wazuh server and return the alerts it raises.

Starts one throwaway wazuh/wazuh-manager container without network access, loads the rule files
next to Wazuh's own rules, and writes every event to the queue that agent events arrive on, as the
XML a Windows agent would send. Wazuh decodes, matches and logs them itself.
"""
import json
import subprocess
import sys
from pathlib import Path
from xml.sax.saxutils import escape

IMAGE = 'wazuh/wazuh-manager:4.14.1'
NAME = 'blue-team-lab-test'

# Runs inside the container: start the two daemons that matter, send the events, wait for them, return the alerts.
INSIDE = r'''
import json, os, socket, subprocess, sys, time
home = '/var/ossec/'
with open(home + 'etc/local_internal_options.conf', 'a') as options:
    # One thread each keeps events in order, so rules that count events give the same answer every time.
    options.write('\nanalysisd.state_interval=1\nanalysisd.decode_winevt_threads=1\nanalysisd.rule_matching_threads=1\n')
check = subprocess.run([home + 'bin/wazuh-analysisd', '-t'], capture_output=True, text=True)
if check.returncode or 'WARNING' in check.stderr:
    sys.exit('Wazuh complained about the rules:\n' + check.stdout + check.stderr)
for daemon in ('wazuh-db', 'wazuh-analysisd'):
    subprocess.run([home + 'bin/' + daemon], check=True, capture_output=True)
queue = home + 'queue/sockets/queue'
for _ in range(60):
    if os.path.exists(queue):
        break
    time.sleep(1)

def state():
    try:
        lines = open(home + 'var/run/wazuh-analysisd.state').read().splitlines()
    except OSError:
        return {}
    return {k: float(v.strip("'")) for k, v in (line.split('=', 1) for line in lines if '=' in line and not line.startswith('#'))}

for _ in range(30):
    if state():
        break
    time.sleep(1)
start = state().get('events_processed', 0)
link = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
link.connect(queue)
link.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 4000000)
sent = 0

def wait(limit):
    """Let Wazuh catch up, so its queue never overflows and drops events."""
    last, still = -1, 0
    while still < 20:
        done = state().get('events_processed', 0) - start
        if sent - done <= limit:
            return
        still = still + 1 if done == last else 0
        last = done
        time.sleep(0.25 if limit else 1)

for line in sys.stdin:
    link.send(b'f:EventChannel:' + line.rstrip('\n').encode())
    sent += 1
    if sent % 2000 == 0:
        wait(6000)
wait(0)
time.sleep(2)
end = state()
unread = [line for line in open(home + 'logs/ossec.log', errors='replace') if 'Could not read XML' in line]
if unread:
    sys.exit(f'Wazuh could not read {len(unread)} events, for example:\n{unread[0][:900]}')
print(json.dumps({'sent': sent, 'processed': int(end['events_processed'] - start), 'dropped': int(end['events_dropped'])}))
sys.stdout.flush()
subprocess.run(['cat', home + 'logs/alerts/alerts.json'])
'''


def event_xml(system, data):
    """One event as Windows writes it. `system` has the header fields, `data` the event's own fields.

    Attributes need single quotes, as Windows writes them: Wazuh cannot read them otherwise.
    """
    fields = ''.join(f"<Data Name='{name}'>{escape(clean(value))}</Data>" for name, value in data.items())
    return ("<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System>"
            f"<Provider Name='{system['provider']}'/><EventID>{system['event_id']}</EventID>"
            f"<Version>{system.get('version', 0)}</Version><Level>{system.get('level', 4)}</Level><Task>{system.get('task', 0)}</Task>"
            f"<Opcode>0</Opcode><Keywords>{system.get('keywords', '0x8000000000000000')}</Keywords>"
            f"<TimeCreated SystemTime='{system['time']}'/><EventRecordID>{system['record']}</EventRecordID><Correlation/>"
            f"<Execution ProcessID='{system.get('pid', 0)}' ThreadID='{system.get('tid', 0)}'/><Channel>{escape(system['channel'])}</Channel>"
            f"<Computer>{escape(system['computer'])}</Computer><Security/></System><EventData>{fields}</EventData></Event>")


def clean(value):
    """Characters XML 1.0 does not allow become a question mark."""
    return ''.join(c if c in '\t\n\r' or ' ' <= c else '?' for c in str(value))


def docker(*args, **options):
    return subprocess.run(['docker', *args], capture_output=True, text=True, encoding='utf-8', **options)


def run(messages, rule_files, name=NAME, before=None):
    """messages: an iterable of {'Message', 'Event'}. Returns (counts, alerts). Use another name to run two at once.

    before(name) is called when the container is ready and nothing was sent yet.
    """
    started = docker('run', '-d', '--rm', '--name', name, '--network', 'none', '--memory', '1500m', '--cpus', '2',
                     '--entrypoint', 'sleep', IMAGE, '1500')
    if started.returncode:
        sys.exit(started.stderr)
    try:
        prepared = docker('exec', name, 'bash', '/etc/cont-init.d/0-wazuh-init')  # the image's own first-start setup
        if prepared.returncode:
            sys.exit(prepared.stdout + prepared.stderr)
        for path in map(Path, rule_files):
            target = f'/var/ossec/etc/rules/{path.name}'
            copied = docker('cp', str(path), f'{name}:{target}')
            if copied.returncode:
                sys.exit(copied.stderr)
            docker('exec', name, 'chown', 'wazuh:wazuh', target)
        if before:
            before(name)
        # Alerts go through a file: the pipe would fill up while events are still being sent.
        docker('exec', '-i', name, 'sh', '-c', 'cat > /tmp/send.py', input=INSIDE)
        work = subprocess.Popen(['docker', 'exec', '-i', name, 'sh', '-c', '/var/ossec/framework/python/bin/python3 /tmp/send.py > /tmp/out.jsonl'],
                                stdin=subprocess.PIPE, stderr=subprocess.PIPE, text=True, encoding='utf-8')
        try:
            for message in messages:
                work.stdin.write(json.dumps(message) + '\n')
            work.stdin.close()
        except (BrokenPipeError, OSError):
            pass  # the script stopped early; its own error is printed below
        errors = work.stderr.read()
        if work.wait():
            sys.exit(errors)
        lines = docker('exec', name, 'cat', '/tmp/out.jsonl').stdout.splitlines()
    finally:
        docker('rm', '-f', name)
    counts = json.loads(lines[0])
    if counts['processed'] < counts['sent'] or counts['dropped']:
        sys.exit(f'Wazuh did not process every event, so the result would be wrong: {counts}')
    return counts, [json.loads(line) for line in lines[1:] if '"win"' in line]
