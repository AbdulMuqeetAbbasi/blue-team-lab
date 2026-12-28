"""Put the recorded attack into Splunk and ask the questions in splunk/README.md again.

  python splunk/run.py start --accept-license    Splunk Free in Docker, reachable only from this computer
  python splunk/run.py load apt29_evals_day1_manual.zip [--first 2000]
  python splunk/run.py check                     runs every search and compares with splunk/results.json
  python splunk/run.py save                      the same, and writes splunk/results.json
  python splunk/run.py search "SPL"              runs one search of your own
  python splunk/run.py app                       puts a changed search or dashboard into Splunk
  python splunk/run.py stop                      removes the container and its data

--accept-license means that you accept the Splunk General Terms: https://www.splunk.com/en_us/legal/splunk-general-terms.html
Splunk Free allows 500 MB a day. The first recording is 192 MB once the collector's own fields are left out.
"""
import json
import secrets
import subprocess
import sys
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'attack-chain'))
import recording  # noqa: E402

IMAGE = 'splunk/splunk:10.0.13'
NAME = 'blue-team-lab-splunk'
APP = '/opt/splunk/etc/apps/blue_team_lab'
STEPS = json.loads((HERE.parent / 'attack-chain' / 'day1' / 'steps.json').read_text(encoding='utf-8'))
# Fields the log collector added. Splunk keeps its own, and they would only use up the daily limit.
DROP = {'@timestamp', '@version', 'host', 'port', 'tags', 'EventReceivedTime', 'SourceModuleName', 'SourceModuleType', 'Keywords', 'ProviderGuid',
        'Opcode', 'OpcodeValue', 'AccountType', 'EventType', 'Severity', 'SeverityValue', 'Version', 'ExecutionProcessID', 'ThreadID', 'Domain',
        'UserID', 'Task', 'Category', 'ActivityID', 'RelatedActivityID', 'EventTime', 'EventID', 'Hostname', 'Channel'}
SEARCHES = {
    'events': '| tstats count where index=attack by host',
    'signals': '`signals` | stats count min(_time) as t by host signal name tactic risk | eval first=strftime(t,"%H:%M:%S") | fields - t | sort host first signal',
    'cases': '`cases` | sort - risk | table host risk tactics signals events case',
    'opened': '`signals` | stats min(_time) as _time by host signal tactic risk | sort 0 host _time | streamstats sum(risk) as total dc(tactic) as stages by host '
              '| where total>=100 AND stages>=3 | stats min(_time) as t by host | eval opened=strftime(t,"%H:%M:%S") | table host opened',
    'lsass': '`sysmon` EventCode IN (8,10) CallTrace="*UNKNOWN*" GrantedAccess IN (0x1f3fff,0x1fffff) | bin _time as second span=1s '
             '| eventstats dc(TargetImage) as programs by host second | search TargetImage="*\\\\lsass.exe" | stats max(programs) as programs values(GrantedAccess) as rights by host '
             '| append [search `sysmon` EventCode=8 TargetImage="*\\\\lsass.exe" | stats count(eval(StartModule="-")) as threads_from_no_file count(eval(StartModule!="-")) as threads_from_windows by host] '
             '| stats values(*) as * by host | fillnull value=0 | sort host',
    'calls_home': '`sysmon` EventCode=3 Initiated=true (Image="C:\\\\ProgramData\\\\*" OR Image="C:\\\\Windows\\\\Temp\\\\*") '
                  'NOT Image="C:\\\\ProgramData\\\\Microsoft\\\\*" | stats count as calls min(_time) as first max(_time) as last by host DestinationIp DestinationPort '
                  '| eval seconds=round(last-first) | table host DestinationIp DestinationPort calls seconds | sort - calls',
}


def docker(*args, **more):
    return subprocess.run(['docker', *args], capture_output=True, text=True, encoding='utf-8', errors='replace', **more)


def must(result):
    if result.returncode:
        sys.exit((result.stderr or result.stdout).strip()[-1500:])
    return result.stdout


def splunk(*args, timeout=600):
    return docker('exec', '-u', 'splunk', NAME, '/opt/splunk/bin/splunk', *args, timeout=timeout)


def ready(seconds=420):
    until = time.time() + seconds
    while time.time() < until:
        state = docker('inspect', NAME, '--format', '{{.State.Status}} {{if .State.Health}}{{.State.Health.Status}}{{end}}').stdout.strip()
        if state == 'running healthy':
            return
        if not state.startswith('running'):
            break
        time.sleep(3)
    sys.exit('Splunk did not start.\n' + docker('logs', '--tail', '25', NAME).stdout)


def start():
    if '--accept-license' not in sys.argv:
        sys.exit(__doc__)
    if docker('inspect', NAME).returncode:
        must(docker('run', '-d', '--name', NAME, '--hostname', 'splunk', '--memory', '3500m', '--cpus', '3', '-p', '127.0.0.1:8000:8000',
                    '-e', 'SPLUNK_START_ARGS=--accept-license', '-e', 'SPLUNK_GENERAL_TERMS=--accept-sgt-current-at-splunk-com',
                    '-e', 'SPLUNK_LICENSE_URI=Free', '-e', f'SPLUNK_PASSWORD={secrets.token_urlsafe(18)}', IMAGE))
        ready()
    app()
    print('Splunk is ready: http://127.0.0.1:8000/en-US/app/blue_team_lab/attack')


def app():
    """Copy the app in again and restart Splunk, so a changed search is used."""
    must(docker('exec', '-u', 'root', NAME, 'rm', '-rf', APP))
    must(docker('cp', str(HERE / 'app' / 'blue_team_lab'), f'{NAME}:{APP}'))
    must(docker('exec', '-u', 'root', NAME, 'chown', '-R', 'splunk:splunk', APP))
    must(splunk('restart'))


def clean(event):
    """One line for Splunk. Field names follow Splunk's own Windows and Sysmon add-ons, so the searches work on other data too."""
    when = recording.utc(event)[:-1]
    when = when if '.' in when else when + '.000'
    row = {'time': when + 'Z', 'ComputerName': event['Hostname'], 'LogName': 'Security' if event['Channel'].lower() == 'security' else event['Channel'],
           'EventCode': event['EventID'], 'RecordNumber': event['RecordNumber']}
    sysmon = event['Channel'].startswith('Microsoft-Windows-Sysmon')
    for name, value in event.items():
        if name in DROP or name in row or value is None or (name == 'Message' and sysmon):  # Sysmon repeats every field in Message
            continue
        row[name] = recording.text(value) if isinstance(value, str) else value
    return json.dumps(row, ensure_ascii=False, separators=(',', ':'))


def load():
    first = int(sys.argv[sys.argv.index('--first') + 1]) if '--first' in sys.argv else None
    with tempfile.TemporaryDirectory(dir=Path(sys.argv[2]).resolve().parent) as folder:
        file, count = Path(folder) / 'events.json', 0
        with file.open('w', encoding='utf-8', newline='\n') as out:
            for event in recording.read(sys.argv[2], STEPS['recording']['sha256']):
                if first and count >= first:
                    break
                out.write(clean(event) + '\n')
                count += 1
        print(f'{count:,} events, {file.stat().st_size / 1e6:.0f} MB')
        must(docker('cp', str(file), f'{NAME}:/tmp/events.json'))
    must(docker('exec', '-u', 'root', NAME, 'chmod', '644', '/tmp/events.json'))
    must(splunk('add', 'oneshot', '/tmp/events.json', '-index', 'attack', '-sourcetype', 'windows:recording'))
    before = -1
    while True:  # wait until the number of events stops growing
        now = sum(int(r['count']) for r in search(SEARCHES['events']))
        if now >= count or now == before:
            break
        before = now
        time.sleep(6)
    must(docker('exec', '-u', 'root', NAME, 'rm', '-f', '/tmp/events.json'))
    print(f'{now:,} events in Splunk')


def search(text):
    out = must(splunk('search', text, '-app', 'blue_team_lab', '-output', 'json', '-maxout', '0', '-earliest_time', '0', '-latest_time', 'now'))
    rows = [json.loads(line) for line in out.splitlines() if line.startswith('{')]
    return [row['result'] for row in rows if 'result' in row and not row.get('preview')]


def results():
    return {'image': IMAGE, 'recording': STEPS['recording']['sha256'], **{name: search(text) for name, text in SEARCHES.items()}}


def main():
    sys.stdout.reconfigure(encoding='utf-8')
    what = sys.argv[1] if len(sys.argv) > 1 else ''
    if what == 'start':
        start()
    elif what == 'load':
        load()
    elif what == 'app':
        app()
    elif what == 'search':
        for row in search(sys.argv[2]):
            print(json.dumps(row, ensure_ascii=False))
    elif what in ('check', 'save'):
        now, file = results(), HERE / 'results.json'
        if what == 'save':
            file.write_text(json.dumps(now, indent=1, ensure_ascii=False) + '\n', encoding='utf-8', newline='\n')
        elif now != json.loads(file.read_text(encoding='utf-8')):
            sys.exit('The answers differ from splunk/results.json.')
        for row in now['cases']:
            print(f"{row['host']:9} risk {row['risk']:>3}, {row['tactics']} stages, {row['signals']} signals: {row['case']}")
    elif what == 'stop':
        must(docker('rm', '-f', '-v', NAME))
    else:
        sys.exit(__doc__)


if __name__ == '__main__':
    main()
