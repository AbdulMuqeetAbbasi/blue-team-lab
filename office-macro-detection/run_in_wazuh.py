"""Run the published rules in a real Wazuh server and check which rule answers each sample event.

Needs Docker and the official image (docker pull wazuh/wazuh-manager:4.14.1). Starts one throwaway
container without network access, loads office-powershell.xml next to Wazuh's own
rules, and writes every event in test-events.json to the queue that agent events arrive on, as the
Sysmon XML a Windows agent would send. Wazuh decodes, matches and logs them itself.

Writes wazuh-results.json. The events are samples; the alerts are Wazuh's own.
"""
import hashlib
import json
import subprocess
import sys
import time
from pathlib import Path
from xml.sax.saxutils import escape

FOLDER = Path(__file__).resolve().parent
IMAGE = 'wazuh/wazuh-manager:4.14.1'
NAME = 'office-macro-detection-test'

INSIDE = r'''
import json, os, re, socket, subprocess, sys, time
home = '/var/ossec/'
conf = home + 'etc/ossec.conf'
text = open(conf).read()
text = re.sub(r'<logall_json>\w+</logall_json>', '<logall_json>yes</logall_json>', text)
open(conf, 'w').write(text)
check = subprocess.run([home + 'bin/wazuh-analysisd', '-t'], capture_output=True, text=True)
if check.returncode:
    sys.exit('Wazuh rejected the rules:\n' + check.stdout + check.stderr)
for daemon in ('wazuh-db', 'wazuh-analysisd'):
    subprocess.run([home + 'bin/' + daemon], check=True, capture_output=True)
queue = home + 'queue/sockets/queue'
for _ in range(60):
    if os.path.exists(queue):
        break
    time.sleep(1)
time.sleep(3)
messages = json.load(sys.stdin)
link = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
link.connect(queue)
for message in messages:
    link.send(('f:EventChannel:' + json.dumps(message)).encode())
archive = home + 'logs/archives/archives.json'
seen = []
for _ in range(40):
    time.sleep(1)
    lines = open(archive).read().splitlines() if os.path.exists(archive) else []
    seen = [line for line in lines if '"channel":"Microsoft-Windows-Sysmon/Operational"' in line]
    if len(seen) >= len(messages):
        break
alerts = [line for line in open(home + 'logs/alerts/alerts.json').read().splitlines() if 'Microsoft-Windows-Sysmon' in line]
print(json.dumps({'events': [json.loads(line) for line in seen], 'alerts': [json.loads(line) for line in alerts]}))
'''


def sysmon_xml(number, event):
    """The event as Windows would hand it to the Wazuh agent."""
    data = event['win']['eventdata']
    names = {'image': 'Image', 'commandLine': 'CommandLine', 'user': 'User', 'parentImage': 'ParentImage'}
    fields = ''.join(f"<Data Name='{names[k]}'>{escape(v)}</Data>" for k, v in data.items())
    event_id = event['win']['system']['eventID']
    return ("<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System>"
            "<Provider Name='Microsoft-Windows-Sysmon' Guid='{5770385f-c22a-43e0-bf4c-06f5698ffbd9}'/>"
            f'<EventID>{event_id}</EventID><Version>5</Version><Level>4</Level><Task>{event_id}</Task><Opcode>0</Opcode>'
            "<Keywords>0x8000000000000000</Keywords><TimeCreated SystemTime='2026-12-24T09:00:00.0000000Z'/>"
            f"<EventRecordID>{number}</EventRecordID><Correlation/><Execution ProcessID='1000' ThreadID='1001'/>"
            '<Channel>Microsoft-Windows-Sysmon/Operational</Channel><Computer>WS-01.lab.example</Computer>'
            f"<Security UserID='S-1-5-18'/></System><EventData>{fields}</EventData></Event>")


def docker(*args, **options):
    return subprocess.run(['docker', *args], capture_output=True, text=True, encoding='utf-8', **options)


def main():
    cases = json.loads((FOLDER / 'test-events.json').read_text(encoding='utf-8'))['events']
    messages = [{'Message': case['title'], 'Event': sysmon_xml(i, case['event'])} for i, case in enumerate(cases, 1)]
    started = docker('run', '-d', '--rm', '--name', NAME, '--network', 'none', '--memory', '2g', '--entrypoint', 'sleep', IMAGE, '600')
    if started.returncode:
        sys.exit(started.stderr)
    try:
        prepared = docker('exec', NAME, 'bash', '/etc/cont-init.d/0-wazuh-init')  # the image's own first-start setup
        if prepared.returncode:
            sys.exit(prepared.stdout + prepared.stderr)
        rules = '/var/ossec/etc/rules/office-powershell.xml'
        copied = docker('cp', str(FOLDER / 'office-powershell.xml'), f'{NAME}:{rules}')
        if copied.returncode:
            sys.exit(copied.stderr)
        docker('exec', NAME, 'chown', 'wazuh:wazuh', rules)
        run = docker('exec', '-i', NAME, '/var/ossec/framework/python/bin/python3', '-c', INSIDE, input=json.dumps(messages))
        if run.returncode:
            sys.exit(run.stdout + run.stderr)
        output = json.loads(run.stdout)
    finally:
        docker('rm', '-f', NAME)

    def by_event(entries):
        return {int(entry['data']['win']['system']['eventRecordID']): entry for entry in entries}

    logged, alerts, results, wrong = by_event(output['events']), by_event(output['alerts']), [], 0
    for number, case in enumerate(cases, 1):
        rule = alerts.get(number, {}).get('rule', {})
        answer = int(rule['id']) if rule else None  # any alert counts, also one from Wazuh's own rules
        ok = number in logged and answer == case['expect']
        wrong += not ok
        print(f"{'ok  ' if ok else 'FAIL'} {case['id']:20} expected {case['expect']}  Wazuh: "
              f"{rule.get('id')} level {rule.get('level')} {rule.get('description')}" + ('' if number in logged else '  (event never logged)'))
        results.append({'id': case['id'], 'rule': answer})
    print(f'{len(cases) - wrong} of {len(cases)} as expected')
    if wrong:
        sys.exit(1)
    (FOLDER / 'wazuh-results.json').write_text(json.dumps({
        'note': 'Which rule answered each sample event in Wazuh itself. The events are samples, not recordings from a real host.',
        'image': IMAGE, 'date': time.strftime('%Y-%m-%d'),
        'sha256': {name: hashlib.sha256((FOLDER / name).read_text(encoding='utf-8').encode()).hexdigest() for name in ('office-powershell.xml', 'test-events.json')},
        'results': results, 'alerts': [alerts[number] for number in sorted(alerts)]}, indent=1) + '\n', encoding='utf-8', newline='\n')


if __name__ == '__main__':
    main()
