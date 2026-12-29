"""Live mode against a running Wazuh server. Replays the first attack and follows Wazuh's own files while it writes them.

  python ai-analyst/live_test.py FILE.zip     needs Docker and the results of replay.py day1; writes ai-analyst/results/live.json

The answers are the ones the AI already gave in replay.py, so no AI is needed. A kind of alarm that was not asked there fails the test.
The cases must come out exactly as when the finished file is read at once.
"""
import json
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

import alarms
import live
import recording
import replay
import triage
import wazuh_lab

HERE = Path(__file__).resolve().parent
LOGS = '/var/ossec/logs/'


def summary(cases):
    return sorted((triage.kind(c['alarm']), c['count'], c['status']) for c in cases)


def main(path):
    plan = json.loads((HERE.parent / 'attack-chain' / 'day1' / 'steps.json').read_text(encoding='utf-8'))['recording']
    rename = alarms.renamed('day1', [{k: e[k] for k in replay.NEED if k in e} for e in recording.read(path, plan['sha256'])])
    ready, sent, followers, delays = threading.Event(), threading.Event(), [], []
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as folder:
        folder = Path(folder)

        def follow(name):
            wazuh_lab.docker('exec', name, 'sed', '-i', 's|<logall_json>no</logall_json>|<logall_json>yes</logall_json>|', '/var/ossec/etc/ossec.conf')
            for file, only in (('alerts/alerts.json', '"level":1[2-6]'), ('archives/archives.json', '"eventID":"1"\\|"level":1[2-6]')):
                out = (folder / Path(file).name).open('wb')
                followers.append(subprocess.Popen(['docker', 'exec', name, 'sh', '-c', f"tail -n +1 -F {LOGS}{file} 2>/dev/null | grep --line-buffered '{only}'"], stdout=out))
            ready.set()

        def send():
            try:
                result.extend(wazuh_lab.run((recording.message(e) for e in recording.read(path, plan['sha256'])), [], wazuh_lab.NAME + '-live', follow))
            finally:
                ready.set()
                sent.set()

        def unknown(alarm):
            strange.append(alarm)
            return {'verdict': 'unclear', 'reason': 'This kind of alarm was not in the batch run.'}

        result, strange = [], []
        batch = json.loads((HERE / 'cases' / 'day1' / 'cases.json').read_text(encoding='utf-8'))
        saved = {triage.kind(c['alarm']): {'verdict': c['verdict'], 'reason': c['reason']} for c in batch}
        sender = threading.Thread(target=send)
        began = time.time()
        sender.start()
        ready.wait()
        desk = live.Desk(folder / 'alerts.json', folder / 'archives.json', folder / 'out', lambda alarm, way: saved.get(triage.kind(alarm)) or unknown(alarm), rename=rename)
        read, first, quiet = 0, None, 0
        while quiet < 6:  # until Wazuh is done and nothing new came for three seconds
            new = desk.read()
            read += new
            if new and not first and not sent.is_set():
                first = time.time() - began
            while desk.answer_one():
                pass
            quiet = quiet + 1 if sent.is_set() and not new else 0
            time.sleep(0.5 if not new else 0)
        sender.join()
        cases, waiting = desk.write_page()
        desk.base.close()
        for follower in followers:
            follower.kill()
        counts, alerts = result
        high = sum(a['rule']['level'] >= 12 for a in alerts)
        print(f'longest wait for the archive {desk.longest:.0f} s, alarms read without their past {desk.blind}')
        out = {'events': counts['sent'], 'high_alarms': high, 'read_live': read, 'first_alarm_read_while_wazuh_was_still_working': first is not None, 'cases': len(cases),
               'for_a_person': sum(c['status'] == 'person' for c in cases), 'same_as_reading_the_finished_file': summary(cases) == summary(batch)}
        print(json.dumps(out, indent=1))
        if not out['same_as_reading_the_finished_file']:
            for alarm in strange[:5]:
                close = max((c['alarm'] for c in batch if c['alarm']['rule'] == alarm['rule']), key=lambda other: sum(other['fields'].get(k) == v for k, v in alarm['fields'].items()), default={'fields': {}})
                print(alarm['title'][:60], {k: (alarm['fields'].get(k), close['fields'].get(k)) for k in {*alarm['fields'], *close['fields']} if alarm['fields'].get(k) != close['fields'].get(k)}, alarm['too_long'], close.get('too_long'))
            a, b = set(summary(cases)), set(summary(batch))
            print(len(a - b), 'only live,', len(b - a), 'only in the file, for example', list(a - b)[:2], list(b - a)[:2])
            sys.exit(1)
        (HERE / 'results' / 'live.json').write_text(json.dumps(out, indent=1) + '\n', encoding='utf-8', newline='\n')


if __name__ == '__main__':
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    main(sys.argv[1])
