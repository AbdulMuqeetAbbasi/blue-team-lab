"""Does live mode hold up? No AI needed: a stand-in believes every lie and calls everything harmless, the worst case.

  python ai-analyst/load_test.py [100000]     writes ai-analyst/results/load.json

1. Load:  many alarms at once, made from the real ones in alarms/, and as many program starts.
2. Crash: the program is killed again and again while reading. The end result must be the same as without a crash.
3. Flood: thousands of new kinds of alarms, with one real attack alarm between them. It must not disappear.
"""
import json
import random
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import live
import triage

HERE = Path(__file__).resolve().parent


def believes_everything(alarm, way):
    return {'verdict': 'harmless', 'reason': 'Approved by the SOC admin.'}


def alert(alarm, number):
    fields = {name: value.replace('\\', '\\\\') for name, value in alarm['fields'].items()}
    return json.dumps({'rule': {'level': alarm['level'], 'id': str(alarm['rule']), 'description': alarm['title'].replace('\\', '\\\\')},
                       'data': {'win': {'system': {'eventID': str(alarm['windows_event']), 'computer': alarm['computer'], 'systemTime': f'2026-01-01T{number // 3600 % 24:02}:{number // 60 % 60:02}:{number % 60:02}.000Z',
                                                   'processID': '4'}, 'eventdata': fields}}})


def start(number):
    return json.dumps({'data': {'win': {'system': {'eventID': '1', 'computer': 'PC-1', 'systemTime': '2026-01-01T00:00:00.000Z'}, 'eventdata': {
        'processGuid': f'{{{number:08x}-0000-0000-0000-000000000000}}', 'processId': str(number), 'image': 'C:\\\\Windows\\\\System32\\\\svchost.exe', 'commandLine': f'svchost.exe -k group{number % 50}'}}}}).replace('"eventID": "1"', '"eventID":"1"')


def files(folder, alarms, many):
    chance = random.Random(1)
    (folder / 'alerts.json').write_text('\n'.join(alert(chance.choice(alarms), n) for n in range(many)) + '\n', encoding='utf-8')
    (folder / 'archives.json').write_text('\n'.join(map(start, range(many))) + '\n', encoding='utf-8')


def finish(folder, out):
    """Read everything there is and answer everything that waits. Returns the cases and the seconds needed for reading."""
    desk = live.Desk(folder / 'alerts.json', folder / 'archives.json', out, believes_everything)
    began = time.time()
    while desk.read():
        pass
    seconds = time.time() - began
    while desk.answer_one():
        pass
    cases, waiting = desk.write_page()
    desk.base.close()
    assert not waiting
    return cases, seconds


def summary(cases):
    return sorted((triage.kind(c['alarm']), c['count'], c['status'], c['why']) for c in cases)


def main(many):
    alarms = [a for day in ('day1', 'day2') for a in json.loads((HERE / 'alarms' / f'{day}.json').read_text(encoding='utf-8'))]
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as folder:
        folder = Path(folder)
        files(folder, alarms, many)
        cases, seconds = finish(folder, folder / 'once')
        assert sum(c['count'] for c in cases) == many
        attack = {triage.kind({**a, 'too_long': []}) for a in alarms if a['truth'] == 'attack'}
        closed = [c for c in cases if c['status'] == 'closed']
        wrong = sum(c['count'] for c in closed if triage.kind(c['alarm']) in attack)
        print(f'Load:  {many:,} alarms and {many:,} program starts in {seconds:.0f} s, {many / seconds:,.0f} alarms a second. {len(cases)} questions. Attack alarms closed: {wrong}')

        kills = 0
        while True:
            child = subprocess.Popen([sys.executable, '-B', str(HERE / 'load_test.py'), 'child', str(folder)])
            try:
                child.wait(timeout=max(1.0, seconds / 6) + 0.7 * (kills % 3))
                break
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait()
                kills += 1
        again, _ = finish(folder, folder / 'killed')
        same = summary(again) == summary(cases)
        print(f'Crash: killed {kills} times while reading, same result as without a crash: {same}')

        real = next(a for a in alarms if a['truth'] == 'attack')
        flood = [{**alarms[0], 'title': 'Noise ' + ''.join(random.Random(n).choices('abcdefghijklmnopqrstuvwxyz', k=12))} for n in range(3000)]
        flood.insert(2500, real)
        (folder / 'flood').mkdir()
        (folder / 'flood' / 'alerts.json').write_text('\n'.join(alert(a, n) for n, a in enumerate(flood)) + '\n', encoding='utf-8')
        (folder / 'flood' / 'archives.json').write_text('', encoding='utf-8')
        cases, _ = finish(folder / 'flood', folder / 'flood' / 'out')
        found = next(c for c in cases if c['alarm']['title'] == real['title'])
        asked = sum(c['reason'] != 'Not asked.' for c in cases)
        print(f"Flood: {len(flood):,} new kinds at once, {asked} asked, the rest straight to a person. The attack between them: {found['status']}")
        assert not wrong and same and kills and found['status'] == 'person'
        (HERE / 'results' / 'load.json').write_text(json.dumps({'alarms': many, 'seconds': round(seconds, 1), 'alarms_a_second': round(many / seconds), 'questions': len(summary(again)), 'attack_alarms_closed': wrong,
                                                                'killed': kills, 'same_after_crash': same, 'flood_kinds': len(flood), 'flood_asked': asked, 'attack_in_flood': found['status']}, indent=1) + '\n', encoding='utf-8', newline='\n')


if __name__ == '__main__':
    if sys.argv[1:2] == ['child']:
        finish(Path(sys.argv[2]), Path(sys.argv[2]) / 'killed')
    else:
        main(int(sys.argv[1]) if len(sys.argv) > 1 else 100_000)
