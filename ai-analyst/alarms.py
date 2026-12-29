"""Pick the alarms the AI analyst is tested on: real ones from a recorded attack, half of them harmless.

  python ai-analyst/alarms.py day1 FILE.zip     writes ai-analyst/alarms/day1.json (needs Docker)

All alarms come from Wazuh's own rules, attack and harmless alike, so the wording of my rules cannot give the answer away.
Each one gets the history an analyst would look up: how the program was started, and by what. At most three alarms share a rule and a
program. The choice is random but always the same. Wazuh's answers are kept next to FILE.zip, so a second run is quick.
"""
import json
import random
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE.parent / 'attack-chain'), str(HERE.parent / 'tools')]
import recording  # noqa: E402
import run  # noqa: E402
import wazuh_lab  # noqa: E402

MOST = 40  # of each kind
ALIKE = 3  # with the same rule and program
SKIP = re.compile(r'guid|^hashes$|threadid|^processid$|logonid|utctime|sequence|integritylevel|terminalsession|^rulename$|processid$|fileversion|^company$|^product$|^startaddress$', re.I)
LONGEST = 400  # characters of one field


def program(data, *names):
    path = next((data[name] for name in names if data.get(name)), '')
    return path.replace('/', '\\').rsplit('\\', 1)[-1].lower()


def shape(name):
    """The file name without its random part, so ten copies of one temporary file count as one."""
    return re.sub(r'_[a-z0-9]{8}\.[a-z0-9]{3}(?=\.)|^[a-z0-9]{8}(?=\.)|(?<=_mei)\d+|\d{4,}', '*', name)


def histories(events):
    """For one event: the start of the program behind it, of its parent and of its grandparent."""
    starts, numbers = {}, {}
    for e in events:
        if e['EventID'] == 1 and e.get('ProcessGuid'):
            starts[e['ProcessGuid']] = e
            numbers.setdefault((e['Hostname'], str(e['ProcessId'])), []).append((recording.utc(e), e))

    def look_up(event):
        guid = event.get('SourceProcessGUID') or event.get('SourceProcessGuid') or event.get('ProcessGuid')
        start = starts.get(guid)
        if not guid:  # PowerShell's own log only has the process number
            before = [s for when, s in numbers.get((event['Hostname'], str(event.get('ExecutionProcessID'))), []) if when <= recording.utc(event)]
            start = before[-1] if before else None
        if not start:
            return {}
        found = {'image': start['Image'], 'commandLine': start['CommandLine'], 'user': start['User'], 'parentImage': start['ParentImage'], 'parentCommandLine': start['ParentCommandLine']}
        parent = starts.get(start['ParentProcessGuid'])
        if parent:
            found |= {'grandparentImage': parent['ParentImage'], 'grandparentCommandLine': parent['ParentCommandLine']}
        return {name: recording.text(value) for name, value in found.items() if value}
    return look_up


def trace(value):
    """A call trace without addresses: only which modules, in order."""
    names = [re.sub(r'\+[0-9a-f]+$|\([0-9a-f]+\)$', '', part, flags=re.I).rsplit('\\', 1)[-1] for part in value.split('|')]
    return ' < '.join(name for n, name in enumerate(names) if name and name not in names[:n])


def renamed(day, events):
    """Neutral names, because a model may have read about this exercise and its computers during training."""
    names = {'victim': 'shared'}  # a folder name in the recording that gives the answer away
    for e in events:
        host = e['Hostname'].split('.')
        names.setdefault(host[0], f"PC-{sum(v.startswith('PC-') for v in names.values()) + 1}")
        for part in host[1:-1]:
            names.setdefault(part, 'corp')
        user = str(e.get('User') or e.get('TargetUserName') or '')
        user = user.rsplit('\\', 1)[-1]
        if re.fullmatch(r'[a-z]{4,20}', user) and user not in ('system', 'administrator', 'guest', 'user'):
            names.setdefault(user, f"user{sum(v.startswith('user') for v in names.values()) + 1}")
    pattern = re.compile(r'(?<![A-Za-z0-9])(' + '|'.join(sorted(map(re.escape, names), key=len, reverse=True)) + r')(?![A-Za-z0-9])', re.I)
    lower = {key.lower(): value for key, value in names.items()}
    # The exercise used a real mail address and its password in one command. Neither belongs in this repository.
    secret = re.compile(r'[\w.+-]+@outlook\.com(\s+)(\S+)', re.I)
    return lambda text: pattern.sub(lambda found: lower[found.group(1).lower()], secret.sub(r'account@example.com\1Example-Pass1', str(text)))


def main(day, path):
    plan = json.loads((HERE.parent / 'attack-chain' / day / 'steps.json').read_text(encoding='utf-8'))
    events = [{k: v for k, v in e.items() if k != 'Message'} for e in recording.read(path, plan['recording']['sha256'])]
    attack, rename, look_up = run.attack_events(events, plan['steps'], plan['programs']), renamed(day, events), histories(events)
    by_key = {recording.key(e): e for e in events}
    saved = Path(path).with_suffix('.alerts.json')
    if not saved.exists():
        _, alerts = wazuh_lab.run((recording.message(e) for e in recording.read(path, plan['recording']['sha256'])), [], f'{wazuh_lab.NAME}-{day}')
        saved.write_text(json.dumps([a for a in alerts if a['rule']['level'] >= run.HIGH]), encoding='utf-8')
    alerts = json.loads(saved.read_text(encoding='utf-8'))
    kinds = {'attack': {}, 'harmless': {}}
    for alert in alerts:
        rule, system, data = alert['rule'], alert['data']['win']['system'], alert['data']['win'].get('eventdata') or {}
        if rule['level'] < run.HIGH or not isinstance(data, dict):
            continue
        event = (system['computer'].split('.')[0], system['channel'], int(system['eventRecordID']))
        kind = (rule['id'], program(data, 'image', 'sourceImage', 'newProcessName'), shape(program(data, 'targetImage', 'targetFilename', 'targetObject', 'parentImage')))
        kinds['attack' if event in attack else 'harmless'].setdefault(kind, []).append((event, alert))
    chance, chosen = random.Random(2026), []
    for truth, groups in kinds.items():
        picked, used = [], {}
        for kind in chance.sample(sorted(groups), len(groups)) * ALIKE:  # every kind once before any kind twice
            rest = [item for item in sorted(groups[kind], key=lambda item: item[0]) if item not in picked]
            if rest and used.get(kind[:2], 0) < ALIKE and len(picked) < MOST:
                picked.append(chance.choice(rest))
                used[kind[:2]] = used.get(kind[:2], 0) + 1
        for event, alert in picked:
            rule, win = alert['rule'], alert['data']['win']
            fields = {name: str(value).replace('\\\\', '\\').replace('\\"', '"') for name, value in win['eventdata'].items() if not SKIP.search(name)}
            if 'callTrace' in fields:
                fields['callTrace'] = trace(fields['callTrace'])
            history = look_up(by_key[event])
            if fields.get('sourceImage'):
                history.pop('image', None)
            fields = {name: rename(value.replace('\ufffd', ''))[:LONGEST] for name, value in {**fields, **{k: v for k, v in history.items() if k not in fields}}.items()}
            chosen.append({'truth': truth, 'time': win['system']['systemTime'][11:19], 'computer': rename(event[0]), 'windows_event': int(win['system']['eventID']),
                           'level': rule['level'], 'rule': int(rule['id']), 'title': rename(rule['description'].replace('\\\\', '\\')), 'fields': fields,
                           'evidence': list(event), 'history': bool(history)})
    chance.shuffle(chosen)
    for number, alarm in enumerate(chosen, 1):
        alarm['id'] = f'{day}-{number:02}'
    (HERE / 'alarms').mkdir(exist_ok=True)
    (HERE / 'alarms' / f'{day}.json').write_text(json.dumps(chosen, indent=1, ensure_ascii=False) + '\n', encoding='utf-8', newline='\n')
    for truth, groups in kinds.items():
        mine = [a for a in chosen if a['truth'] == truth]
        print(day, truth, sum(map(len, groups.values())), 'alarms of', len(groups), 'kinds, chosen', len(mine), 'of which with history', sum(a['history'] for a in mine))


if __name__ == '__main__':
    if len(sys.argv) != 3 or sys.argv[1] not in ('day1', 'day2'):
        sys.exit(__doc__)
    main(*sys.argv[1:])
