"""Test every rule in this repository in a real Wazuh server. Needs Docker and Python 3, nothing else.

  python attack-chain/run.py tests                   written events: does the right rule answer, and do harmless look-alikes stay quiet?
  python attack-chain/run.py replay day1 FILE.zip    a whole recorded attack, first with Wazuh's own rules, then with these added
  python attack-chain/run.py replay day2 FILE.zip    a second attack, recorded on another day
  add --check                                        compare with the saved results instead of saving new ones (GitHub Actions does this)

Results are saved in attack-chain/results/.
"""
import collections
import hashlib
import json
import re
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parent
sys.path[:0] = [str(REPO / 'tools'), str(HERE)]
import recording  # noqa: E402
import wazuh_lab  # noqa: E402

RULES = [REPO / 'office-macro-detection/office-powershell.xml', HERE / 'rules/tuning.xml', HERE / 'rules/intrusion.xml', HERE / 'rules/lessons.xml',
         REPO / 'active-directory/rules/ad-attacks.xml']
TESTS = [HERE / 'test-events.json', REPO / 'active-directory/test-events.json']
HIGH = 12  # the level at which Wazuh sends an email in its default setup
SLACK = 5  # seconds that the answer of a counting rule may move between two runs
LOGS = {'sysmon': ('Microsoft-Windows-Sysmon', 'Microsoft-Windows-Sysmon/Operational', 4, '0x8000000000000000'),
        'powershell': ('Microsoft-Windows-PowerShell', 'Microsoft-Windows-PowerShell/Operational', 5, '0x0'),
        'security': ('Microsoft-Windows-Security-Auditing', 'Security', 0, '0x8020000000000000')}


def sha(path):
    return hashlib.sha256(Path(path).read_text(encoding='utf-8').encode()).hexdigest()


def save(name, result, check, indent=1, same=lambda saved, new: saved == new):
    path = HERE / 'results' / name
    if check:
        saved = json.loads(path.read_text(encoding='utf-8'))
        saved.pop('date', None), result.pop('date', None)
        if not same(saved, json.loads(json.dumps(result))):
            sys.exit(f'The result differs from the saved {path.name}.')
        print(f'Same result as the saved {path.name}.')
        return
    path.parent.mkdir(exist_ok=True)
    path.write_text(json.dumps(result, indent=indent, ensure_ascii=False, separators=None if indent else (',', ':')) + '\n', encoding='utf-8', newline='\n')


def tests(check):
    cases, messages, owner = [], [], {}
    for path in TESTS:
        cases += json.loads(path.read_text(encoding='utf-8'))['events']
    for case in cases:
        provider, channel, level, keywords = LOGS[case['log']]
        for _ in range(case.get('repeat', 1)):
            record = len(messages) + 1
            owner[record] = case['id']
            system = {'provider': provider, 'event_id': case['event_id'], 'level': level, 'keywords': keywords, 'channel': channel,
                      'time': '2026-12-29T09:00:00.0000000Z', 'record': record, 'computer': f"{case['id']}.lab.example"}
            words = case['title'] + '\r\n' + '\r\n'.join(f'{name}: {value}' for name, value in case['data'].items())
            messages.append({'Message': words, 'Event': wazuh_lab.event_xml(system, case['data'])})
    _, alerts = wazuh_lab.run(messages, RULES)
    answers = collections.defaultdict(list)
    for alert in alerts:
        answers[owner[int(alert['data']['win']['system']['eventRecordID'])]].append(alert['rule'])
    wrong, results = 0, []
    for case in cases:
        top = max(answers[case['id']], key=lambda rule: rule['level'], default=None)
        ok = (not top or top['level'] < HIGH) if case['expect'] is None else bool(top) and int(top['id']) == case['expect']
        wrong += not ok
        found = f"rule {top['id']}, level {top['level']}" if top else 'no alert'
        print(f"{'ok  ' if ok else 'FAIL'} {case['title']}: {found}" + ('' if ok else f" (expected {case['expect']})"))
        results.append({'id': case['id'], 'expected': case['expect'], 'rule': int(top['id']) if top else None, 'level': top['level'] if top else 0})
    harmless = sum(case['expect'] is None for case in cases)
    print(f'{len(cases) - wrong} of {len(cases)} as expected ({len(cases) - harmless} that must be answered, {harmless} harmless)')
    if wrong:
        sys.exit(1)
    save('tests.json', {'image': wazuh_lab.IMAGE, 'date': time.strftime('%Y-%m-%d'), 'sha256': {p.name: sha(p) for p in RULES},
                        'events': len(cases), 'harmless': harmless, 'results': results}, check)


def attack_events(events, steps, programs):
    """Events that belong to the attack: everything the attacker's programs did, plus the listed evidence of each step."""
    first = re.compile(programs, re.I)
    processes, numbers, keys = set(), set(), {tuple(item) for step in steps for item in step['evidence']}
    starts = sorted((e for e in events if e['EventID'] == 1 and e.get('UtcTime')), key=lambda e: e['UtcTime'])
    for e in starts:
        if e['ParentProcessGuid'] in processes or first.search(' '.join((e['Image'], e['ParentImage'], recording.text(e['CommandLine'])))):
            processes.add(e['ProcessGuid'])
            numbers.add((e['Hostname'], str(e['ProcessId'])))
    for e in events:
        powershell = 'PowerShell/Operational' in e['Channel'] and (e['Hostname'], str(e['ExecutionProcessID'])) in numbers
        if powershell or processes & {e.get('ProcessGuid'), e.get('SourceProcessGUID'), e.get('SourceProcessGuid')}:
            keys.add(recording.key(e))
    return keys


def alarm_list(lines, steps):
    """Every high-priority alarm, small enough for a web page: seconds after the start, computer, level, rule, text, attack or not, step."""
    owner = {tuple(item): step['id'] for step in reversed(steps) for item in step['evidence']}
    start, computers, texts = min(line[0] for rows in lines.values() for line in rows)[:16] + ':00', [], []
    result = {'start': start + 'Z', 'high': HIGH, 'computers': computers, 'texts': texts}

    def number(items, item):
        if item not in items:
            items.append(item)
        return items.index(item)

    for name, rows in lines.items():
        result[name] = []
        for when, key, mark, rule in sorted(rows, key=lambda row: row[:3]):
            seconds = (datetime.fromisoformat(when.rstrip('Z')[:23]) - datetime.fromisoformat(start)).total_seconds()
            words = rule['description'].replace('\\\\', '\\').replace('\\"', '"')
            result[name].append([round(seconds, 3), number(computers, key[0]), rule['level'], int(rule['id']), number(texts, words), int(mark == '#'), owner.get(key, 0)])
    return result


def same_alarms(saved, new):
    """Same alarms in both runs? A rule that counts answers at the 50th call, and which call that is moves a little from run to run.

    Only the time of those alarms may differ, by a few seconds. Everything else has to be identical.
    """
    counting = {int(number) for path in RULES for number in re.findall(r'<rule id="(\d+)"[^>]*\sfrequency=', path.read_text(encoding='utf-8'))}

    def rows(data):  # the time comes last, so alarms that are otherwise equal are compared in time order
        return sorted([name, data['computers'][computer], level, rule, data['texts'][text], attack, step, seconds]
                      for name in ('before', 'after') for seconds, computer, level, rule, text, attack, step in data[name])

    a, b = rows(saved), rows(new)
    return (saved['start'], saved['high'], len(a)) == (new['start'], new['high'], len(b)) and all(
        x[:-1] == y[:-1] and abs(x[-1] - y[-1]) <= (SLACK if x[3] in counting else 0) for x, y in zip(a, b))


def replay(day, path, check):
    plan = json.loads((HERE / day / 'steps.json').read_text(encoding='utf-8'))
    steps, sha256 = plan['steps'], plan['recording']['sha256']
    fields = {'EventID', 'UtcTime', 'Hostname', 'Channel', 'RecordNumber', 'ParentProcessGuid', 'ProcessGuid', 'SourceProcessGUID',
              'SourceProcessGuid', 'Image', 'ParentImage', 'CommandLine', 'ProcessId', 'ExecutionProcessID'}
    attack = attack_events([{k: v for k, v in e.items() if k in fields} for e in recording.read(path, sha256)], steps, plan['programs'])
    result = {'recording': plan['recording'], 'image': wazuh_lab.IMAGE,
              'date': time.strftime('%Y-%m-%d'), 'sha256': {p.name: sha(p) for p in RULES}}
    best, lines = {}, {}

    def answers(name, rules):
        return wazuh_lab.run((recording.message(e) for e in recording.read(path, sha256)), rules, f'{wazuh_lab.NAME}-{name}')

    with ThreadPoolExecutor(2) as pool:
        runs = {name: pool.submit(answers, name, rules) for name, rules in (('before', []), ('after', RULES))}
    for name, work in runs.items():
        counts, alerts = work.result()
        result['recording']['events'] = counts['sent']
        found, high, noise, line = {}, collections.Counter(), collections.Counter(), []
        for alert in alerts:
            system, rule = alert['data']['win']['system'], alert['rule']
            key = (system['computer'].split('.')[0], system['channel'], int(system['eventRecordID']))
            if key not in found or rule['level'] > found[key]['level']:
                found[key] = rule
            if rule['level'] >= HIGH:
                high['attack' if key in attack else 'other'] += 1
                line.append((system['systemTime'], key, '#' if key in attack else '.', rule))
                if key not in attack:
                    noise[rule['id']] += 1
        best[name], lines[name] = found, line
        result[name] = {'alerts': len(alerts), 'high': sum(high.values()), 'high_attack': high['attack'], 'high_other': high['other'],
                        'high_other_by_rule': dict(sorted(noise.items())), 'high_in_time_order': ''.join(mark for _, _, mark, _ in sorted(line, key=lambda row: row[:3]))}
        print(f"{name:6} {len(alerts)} alerts, {sum(high.values())} high priority: {high['attack']} from the attack, {high['other']} from normal activity")
    result['steps'] = []
    for step in steps:
        row = {'id': step['id'], 'name': step['name']}
        for name in ('before', 'after'):
            rules = [best[name][tuple(item)] for item in step['evidence'] if tuple(item) in best[name]]
            top = max(rules, key=lambda rule: rule['level'], default=None)
            row[name] = {'level': top['level'], 'rule': int(top['id'])} if top else {'level': 0, 'rule': None}
        result['steps'].append(row)
        print(f"{step['id']:>2} {step['name']:62} {row['before']['level']:>2} -> {row['after']['level']:>2}  (rule {row['after']['rule']})")
    for name in ('before', 'after'):
        result[name]['steps_high'] = sum(row[name]['level'] >= HIGH for row in result['steps'])
        print(f"{name:6} {result[name]['steps_high']} of {len(steps)} attack steps raise a high-priority alert")
    save(f'{day}.json', result, check)
    if day == 'day1':  # the picture on the front page and the playable version use these
        save('day1-alarms.json', alarm_list(lines, steps), check, indent=None, same=same_alarms)


if __name__ == '__main__':
    words = [word for word in sys.argv[1:] if word != '--check']
    if words[:1] == ['tests'] and len(words) == 1:
        tests('--check' in sys.argv)
    elif words[:1] == ['replay'] and len(words) == 3 and words[1] in ('day1', 'day2'):
        replay(words[1], words[2], '--check' in sys.argv)
    else:
        sys.exit(__doc__)
