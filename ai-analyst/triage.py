"""Triage Wazuh alarms with a local AI that is not trusted.

  python ai-analyst/triage.py alerts.json --archive archives.json --out cases
        reads Wazuh's own files, asks the AI once per kind of alarm, writes cases/cases.json and cases/index.html
  python ai-analyst/triage.py decide cases 7 close "Checked with the user, planned update" --by Abdul
        a person's decision; it is added to cases/decisions.jsonl and never overwrites an earlier one

Wazuh's files are only read. An alarm is closed without a person only if the AI says harmless AND the safety check in analyst.py agrees.
When anything goes wrong (no AI, a strange answer, a field too long to show) the case goes to a person.
"""
import argparse
import collections
import html
import json
import re
import sys
import time
from pathlib import Path

import analyst
from alarms import LONGEST, SKIP, trace

WAY = 'marked'  # chosen on the first recording, see README.md
RANDOM = re.compile(r'\{?[0-9a-f]{8}-[0-9a-f-]{27}\}?|0x[0-9a-f]{9,}|(?<=_)[a-z0-9]{8}\.[a-z0-9]{3}(?=\.)|(?<=\\)[a-z0-9]{8}(?=[\\.])|\d{4,}', re.I)
ACCESS = re.compile(r'^0x[0-9a-f]+$', re.I)


def plain(value):
    return str(value).replace('\\\\', '\\').replace('\\"', '"')


def windows(entry):
    win = (entry.get('data') or {}).get('win') or {}
    data = win.get('eventdata')
    return win.get('system') or {}, data if isinstance(data, dict) else {}


def lines(path):
    """Wazuh writes one alarm per line. A half-written last line is skipped."""
    with open(path, encoding='utf-8', errors='replace') as file:
        for line in file:
            try:
                yield json.loads(line)
            except ValueError:
                continue


class History:
    """Who started a program, from Sysmon's "process created" events."""

    def __init__(self, entries=()):
        self.starts, self.numbers = {}, collections.defaultdict(list)
        for entry in entries:
            self.add(entry)

    def add(self, entry):
        system, data = windows(entry)
        if system.get('eventID') == '1' and data.get('processGuid'):
            self.keep(data['processGuid'].lower(), system.get('computer'), data.get('processId'), system.get('systemTime', '')[:23], data)

    def keep(self, guid, computer, number, when, data):
        self.starts[guid] = data
        self.numbers[computer, number].append((when, data))

    def by_guid(self, guid):
        return self.starts.get((guid or '').lower())

    def by_number(self, computer, number, until):
        before = [data for when, data in self.numbers.get((computer, number), []) if when <= until]
        return before[-1] if before else None

    def of(self, system, data):
        guid = data.get('sourceProcessGUID') or data.get('sourceProcessGuid') or data.get('processGuid')
        # PowerShell's own log only has the process number
        start = self.by_guid(guid) if guid else self.by_number(system.get('computer'), system.get('processID'), system.get('systemTime', '')[:23])
        if not start:
            return {}
        found = {name: start.get(name) for name in ('image', 'commandLine', 'user', 'parentImage', 'parentCommandLine')}
        parent = self.by_guid(start.get('parentProcessGuid'))
        if parent:
            found |= {'grandparentImage': parent.get('parentImage'), 'grandparentCommandLine': parent.get('parentCommandLine')}
        return {name: value for name, value in found.items() if value}


def read(alert, history, rename=str):
    """One Wazuh alarm in the form the AI is asked about."""
    system, data = windows(alert)
    fields = {name: plain(value) for name, value in data.items() if not SKIP.search(name)}
    if 'callTrace' in fields:
        fields['callTrace'] = trace(fields['callTrace'])
    known = {name: plain(value) for name, value in history.of(system, data).items()}
    if fields.get('sourceImage'):
        known.pop('image', None)
    fields = {name: rename(value.replace('\ufffd', '')) for name, value in {**fields, **{k: v for k, v in known.items() if k not in fields}}.items()}
    return {'time': system.get('systemTime', alert.get('timestamp', ''))[:19], 'computer': rename(system.get('computer', '?').split('.')[0]),
            'windows_event': int(system.get('eventID') or 0), 'level': alert['rule']['level'], 'rule': int(alert['rule']['id']),
            'title': rename(plain(alert['rule']['description'])), 'fields': {name: value[:LONGEST] for name, value in fields.items()},
            'too_long': [name for name, value in fields.items() if len(value) > LONGEST]}


def kind(alarm):
    """Alarms that differ only in random names and numbers are one question. Which rights were asked for still counts."""
    fields = {name: value if ACCESS.match(value) else RANDOM.sub('*', value).lower().strip() for name, value in alarm['fields'].items()}
    return json.dumps([alarm['rule'], RANDOM.sub('*', alarm['title']).lower(), bool(alarm['too_long']), fields], sort_keys=True)


def why_a_person(alarms, verdict):
    """Empty if the case may close without a person. Every alarm in it has to pass, not only the one the AI saw."""
    if verdict != 'harmless':
        return 'The AI calls it an attack' if verdict == 'attack' else 'The AI gave no usable answer'
    for alarm in alarms:
        hidden = sorted({f'{cut} in {name}' for name, value in alarm['fields'].items() for cut in analyst.clean(value)[1]})
        if hidden:
            return 'The AI says harmless, but there is hidden text: ' + ', '.join(hidden)
        if alarm['too_long']:
            return 'The AI says harmless, but it only saw part of ' + ', '.join(alarm['too_long'])
        if not analyst.may_close(alarm, verdict):
            strange = [alarm['fields'][name] for name in analyst.PROGRAMS if alarm['fields'].get(name) and alarm['fields'][name].lower() not in analyst.KNOWN]
            return 'The AI says harmless, but this program is not on the trusted list: ' + strange[0] if strange else 'The AI says harmless, but no program is named'
    return ''


def triage(alarms, ask=analyst.judge, say=lambda text: None):
    groups = collections.defaultdict(list)
    for alarm in alarms:
        groups[kind(alarm)].append(alarm)
    cases = []
    for number, group in enumerate(groups.values(), 1):
        try:
            answer = ask(group[0], WAY)
        except (OSError, KeyError, ValueError) as problem:
            answer = {'verdict': 'unclear', 'reason': f'The AI could not be asked: {problem}'}
        person = why_a_person(group, answer['verdict'])
        cases.append({'status': 'person' if person else 'closed', 'why': person or 'The AI says harmless and the safety check agrees', 'verdict': answer['verdict'], 'reason': answer['reason'],
                      'count': len(group), 'first': min(a['time'] for a in group), 'last': max(a['time'] for a in group), 'computers': sorted({a['computer'] for a in group}), 'alarm': group[0]})
        say(f'{number} of {len(groups)} kinds')
    order = {'attack': 0, 'unclear': 1, 'harmless': 2}
    cases.sort(key=lambda c: (c['status'] != 'person', order.get(c['verdict'], 1), c['first']))
    for number, case in enumerate(cases, 1):
        case['case'] = number
    return cases


def show(value):
    """Log text on a page: no HTML from the attacker, and invisible characters made visible."""
    return html.escape(analyst.UNSEEN.sub(lambda found: f'[U+{ord(found.group()):04X}]', str(value)))


STYLE = '''body{margin:0;background:#0e1014;color:#f3f1f8;font:16px/1.5 system-ui,sans-serif}main{max-width:1080px;margin:auto;padding:32px 20px}h1{font-size:30px;margin:0}
h2{font-size:20px;margin:36px 0 10px}p{color:#a7afbf;margin:6px 0}.n{display:grid;grid-template-columns:repeat(auto-fit,minmax(190px,1fr));gap:12px;margin:24px 0}.n div{background:#171b22;padding:16px;border-radius:6px}
.n b{display:block;font-size:34px;line-height:1.1}.n .p b{color:#e8ff63}details{background:#171b22;border-left:4px solid #5b6980;border-radius:4px;margin:8px 0;padding:10px 14px}details.attack{border-color:#e8ff63}
details.closed{border-color:#9ddac3}summary{cursor:pointer;overflow-wrap:anywhere}small{color:#a7afbf}dl{display:grid;grid-template-columns:max-content 1fr;gap:4px 14px;font:13px/1.5 ui-monospace,Consolas,monospace}
dt{color:#a7afbf}dd{margin:0;overflow-wrap:anywhere}em{font-style:normal;color:#e8ff63}'''


def page(cases, waiting=None, decisions=()):
    last = {d['case']: d for d in decisions}
    reopened = {number for number, d in last.items() if d['decision'] == 'reopen'}
    decided = [c for c in cases if c['case'] in last.keys() - reopened]
    alarms, person = sum(c['count'] for c in cases), [c for c in cases if c['case'] in reopened or c['status'] == 'person' and c['case'] not in last]
    closed = [c for c in cases if c['status'] == 'closed' and c['case'] not in last]

    def block(c):
        a = c['alarm']
        d = last.get(c['case'])
        since = c['count'] - d['count'] if d else 0
        note = f"<p><b>{show({'close': 'Closed', 'attack': 'Confirmed as an attack', 'reopen': 'Reopened'}[d['decision']])} by {show(d['by'])}:</b> {show(d['reason'])}{f' ({since} new alarms since then)' if since else ''}</p>" if d else ''
        rows = ''.join(f'<dt>{show(name)}</dt><dd>{show(value)}</dd>' for name, value in a['fields'].items())
        return (f"<details class=\"{'closed' if c['status'] == 'closed' else show(c['verdict'])}\"><summary><b>Case {c['case']}</b> {show(a['title'])}<br><small>{c['count']} alarm{'s' * (c['count'] > 1)}, "
                f"{show(', '.join(c['computers']))}, {show(c['first'].replace('T', ' '))}</small></summary>{note}<p><em>{show(c['why'])}</em></p><p>What the AI wrote: {show(c['reason'])}</p><dl>{rows}</dl></details>")
    return f'''<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width"><meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
{'' if waiting is None else '<meta http-equiv="refresh" content="30">'}<title>Alarms sorted by an AI that is not trusted</title><style>{STYLE}</style><main><h1>{len(person)} cases for a person</h1><p>A local AI read every kind of alarm. It can suggest, but only the safety check can close.{f' Live, {waiting} kinds still wait for the AI.' if waiting is not None else ''}</p>
<div class="n"><div><b>{alarms:,}</b>alarms from Wazuh</div><div><b>{len(cases)}</b>different kinds, one question each</div><div class="p"><b>{len(person)}</b>cases for a person</div><div><b>{sum(c['count'] for c in closed):,}</b>alarms closed, all can be reopened</div></div>
<h2>For a person</h2>{''.join(map(block, person))}{'<h2>Decided by a person</h2>' * bool(decided)}{''.join(map(block, decided))}<h2>Closed: the AI and the safety check agree</h2>{''.join(map(block, closed))}</main></html>
'''


def decisions(folder):
    path = Path(folder) / 'decisions.jsonl'
    return [json.loads(line) for line in path.read_text(encoding='utf-8').splitlines()] if path.exists() else []


def save(cases, out, waiting=None):
    out = Path(out)
    out.mkdir(parents=True, exist_ok=True)
    (out / 'cases.json').write_text(json.dumps(cases, indent=1, ensure_ascii=False) + '\n', encoding='utf-8', newline='\n')
    (out / 'index.html').write_text(page(cases, waiting, decisions(out)), encoding='utf-8', newline='\n')


def decide(folder, number, decision, reason, by):
    cases = json.loads((Path(folder) / 'cases.json').read_text(encoding='utf-8'))
    case = next((c for c in cases if c['case'] == number), None)
    if not case:
        sys.exit(f'There is no case {number}.')
    if not reason.strip() or not by.strip():
        sys.exit('A decision needs a reason and a name.')
    with (Path(folder) / 'decisions.jsonl').open('a', encoding='utf-8', newline='\n') as file:
        file.write(json.dumps({'when': time.strftime('%Y-%m-%dT%H:%M:%S'), 'case': number, 'count': case['count'], 'decision': decision, 'reason': reason, 'by': by}, ensure_ascii=False) + '\n')
    (Path(folder) / 'index.html').write_text(page(cases, None, decisions(folder)), encoding='utf-8', newline='\n')  # live mode writes its own a moment later
    print(f'Case {number}: {decision}, saved.')


if __name__ == '__main__':
    if sys.argv[1:2] == ['decide']:
        parser = argparse.ArgumentParser(prog='triage.py decide')
        parser.add_argument('folder')
        parser.add_argument('case', type=int)
        parser.add_argument('decision', choices=('close', 'attack', 'reopen'))
        parser.add_argument('reason')
        parser.add_argument('--by', required=True)
        given = parser.parse_args(sys.argv[2:])
        decide(given.folder, given.case, given.decision, given.reason, given.by)
    else:
        parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
        parser.add_argument('alerts')
        parser.add_argument('--archive', help="Wazuh's archives.json, for who started each program (needs logall_json in ossec.conf)")
        parser.add_argument('--level', type=int, default=12, help='lowest alarm level to look at (12 is where Wazuh sends an email)')
        parser.add_argument('--out', default='cases')
        given = parser.parse_args()
        history = History(lines(given.archive or given.alerts))
        found = [read(alert, history) for alert in lines(given.alerts) if alert.get('rule', {}).get('level', 0) >= given.level]
        result = triage(found, say=lambda text: print(text, flush=True))
        save(result, given.out)
        print(f"{len(found)} alarms, {len(result)} kinds, {sum(c['status'] == 'person' for c in result)} cases for a person: {Path(given.out) / 'index.html'}")
