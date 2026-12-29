"""Run the whole triage tool on every high alarm of a recorded attack and compare with the truth.

  python ai-analyst/replay.py day1 FILE.zip [--count]     writes ai-analyst/results/day1-triage.json and the case page

alarms.py has to run first: it saves Wazuh's answers next to FILE.zip. --count only counts the questions and asks nothing.
"""
import json
import sys
from pathlib import Path

import alarms
import analyst
import recording
import run
import triage

HERE = Path(__file__).resolve().parent
NEED = ('EventID', 'UtcTime', 'EventTime', 'Hostname', 'Channel', 'RecordNumber', 'ExecutionProcessID', 'ProcessGuid', 'ParentProcessGuid', 'SourceProcessGUID', 'SourceProcessGuid', 'ProcessId', 'Image',
        'ParentImage', 'CommandLine', 'ParentCommandLine', 'User', 'TargetUserName')
START = {'ProcessGuid': 'processGuid', 'ParentProcessGuid': 'parentProcessGuid', 'ProcessId': 'processId', 'Image': 'image', 'CommandLine': 'commandLine', 'User': 'user', 'ParentImage': 'parentImage', 'ParentCommandLine': 'parentCommandLine'}


def escaped(value):
    """As Wazuh writes it."""
    return recording.text(value).replace('\\', '\\\\').replace('"', '\\"')


def load(day, path):
    plan = json.loads((HERE.parent / 'attack-chain' / day / 'steps.json').read_text(encoding='utf-8'))
    events = [{name: e[name] for name in NEED if name in e} for e in recording.read(path, plan['recording']['sha256'])]
    attack, rename = run.attack_events(events, plan['steps'], plan['programs']), alarms.renamed(day, events)
    history = triage.History({'data': {'win': {'system': {'eventID': '1', 'computer': e['Hostname'], 'systemTime': recording.utc(e)},
                                               'eventdata': {new: escaped(e[old]) for old, new in START.items() if e.get(old) is not None}}}} for e in events if e['EventID'] == 1)
    alerts = [a for a in json.loads(Path(path).with_suffix('.alerts.json').read_text(encoding='utf-8')) if isinstance(a['data']['win'].get('eventdata'), dict)]
    found = []
    for alert in alerts:
        system = alert['data']['win']['system']
        event = system['computer'].split('.')[0], system['channel'], int(system['eventRecordID'])
        found.append({**triage.read(alert, history, rename), 'truth': 'attack' if event in attack else 'harmless', 'evidence': list(event)})
    return found


def remembered(path):
    """Ask the AI, and keep every answer, so a stopped run continues where it was."""
    saved = {json.loads(line)['kind']: json.loads(line)['answer'] for line in path.read_text(encoding='utf-8').splitlines()} if path.exists() else {}

    def ask(alarm, way):
        kind = way + triage.kind(alarm)
        if kind not in saved:
            saved[kind] = analyst.judge(alarm, way)
            with path.open('a', encoding='utf-8', newline='\n') as file:
                file.write(json.dumps({'kind': kind, 'answer': saved[kind]}, ensure_ascii=False) + '\n')
        return saved[kind]
    return ask


def score(cases, truth):
    """truth: for each kind of alarm, how many of its alarms were part of the attack."""
    out = {'alarms': sum(c['count'] for c in cases), 'questions': len(cases)}
    for status in ('person', 'closed'):
        mine = [c for c in cases if c['status'] == status]
        out[status] = {'cases': len(mine), 'alarms': sum(c['count'] for c in mine), 'attack_alarms': sum(truth[triage.kind(c['alarm'])] for c in mine)}
    out['cases_by_verdict'] = {v: sum(c['verdict'] == v and c['status'] == 'person' for c in cases) for v in ('attack', 'harmless', 'unclear')}
    attack = [c for c in cases if truth[triage.kind(c['alarm'])]]
    out['attack_cases'] = {'all': len(attack), 'ai_said_harmless': sum(c['verdict'] == 'harmless' for c in attack)}
    return out


if __name__ == '__main__':
    if len(sys.argv) < 3 or sys.argv[1] not in ('day1', 'day2'):
        sys.exit(__doc__)
    day, found = sys.argv[1], load(*sys.argv[1:3])
    truth = {}
    for alarm in found:
        truth[triage.kind(alarm)] = truth.get(triage.kind(alarm), 0) + (alarm['truth'] == 'attack')
    print(day, len(found), 'alarms,', len(truth), 'questions,', sum(map(bool, truth.values())), 'of them about the attack', flush=True)
    if '--count' not in sys.argv:
        cases = triage.triage([{k: v for k, v in a.items() if k != 'truth'} for a in found], remembered(HERE / 'results' / f'{day}-triage-answers.jsonl'), lambda text: print(text, flush=True))
        result = score(cases, truth)
        triage.save(cases, HERE / 'cases' / day)
        (HERE / 'results' / f'{day}-triage.json').write_text(json.dumps({'way': triage.WAY, **result}, indent=1) + '\n', encoding='utf-8', newline='\n')
        print(json.dumps(result, indent=1))
