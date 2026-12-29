"""Write the coverage pages and the pictures from the saved results, so no number is typed by hand.

  python tools/report.py            writes coverage/README.md, coverage/navigator-layer.json, alerts.svg and attack.svg,
                                    and the pictures in ai-analyst
  python tools/report.py --check    only checks that they are up to date (GitHub Actions does this)
"""
import json
import sys
from pathlib import Path

from ai_picture import pictures
from picture import moving

REPO = Path(__file__).resolve().parent.parent
CHAIN = REPO / 'attack-chain'
HIGH = 12
OWN = range(100000, 120000)  # Wazuh reserves these numbers for your own rules
DAYS = {'day1': 'First attack', 'day2': 'Second attack'}


def load(path):
    return json.loads((CHAIN / path).read_text(encoding='utf-8'))


def rows():
    """Every attack step with its techniques and what answered it."""
    for day in DAYS:
        results = {row['id']: row for row in load(f'results/{day}.json')['steps']}
        for step in load(f'{day}/steps.json')['steps']:
            yield day, step, results[step['id']]


def level(cell):
    return f"{cell['level']}" if cell['level'] else 'none'


def coverage():
    unseen = {row['id']: row['after'] for row in load('results/day2-unseen.json')['steps']}
    text = ['# Coverage: every attack step and what answered it', '',
            'Written by [tools/report.py](../tools/report.py) from the [saved test results](../attack-chain/results). '
            f'**Bold** means level {HIGH} or higher, the level at which Wazuh sends an email by default. '
            'Rules from 100200 up are mine, the rest are Wazuh\'s own.', '',
            'For a map view, open [navigator-layer.json](navigator-layer.json) in the '
            '[ATT&CK Navigator](https://mitre-attack.github.io/attack-navigator/) (Open Existing Layer > Upload from local).', '']
    for day, title in DAYS.items():
        results = load(f'results/{day}.json')
        total = len(results['steps'])
        text += [f'## {title}', '']
        if day == 'day1':
            text += [f"High-priority alerts on **{results['before']['steps_high']}** of {total} steps with Wazuh alone, "
                     f"**{results['after']['steps_high']}** of {total} with these rules.", '',
                     '| # | Step | ATT&CK | Wazuh alone | With my rules | Rule |', '|---|---|---|---|---|---|']
        else:
            first = load('results/day2-unseen.json')['after']['steps_high']
            text += [f"High-priority alerts on **{results['before']['steps_high']}** of {total} steps with Wazuh alone, **{first}** when the "
                     f"rules from the first attack met this one unseen, and **{results['after']['steps_high']}** after I wrote rules for what was missed.", '',
                     '| # | Step | ATT&CK | Wazuh alone | Unseen test | After the lessons | Rule |', '|---|---|---|---|---|---|---|']
        for which, step, row in rows():
            if which != day:
                continue
            ids = ', '.join(f"[{t}](https://attack.mitre.org/techniques/{t.replace('.', '/')}/)" for t in step['attack'])
            cells = [row['before']] + ([unseen[step['id']]] if day == 'day2' else []) + [row['after']]
            shown = ' | '.join(f'**{level(c)}**' if c['level'] >= HIGH else level(c) for c in cells)
            text.append(f"| {step['id']} | {step['name']} | {ids} | {shown} | {row['after']['rule'] or ''} |")
        text.append('')
    return '\n'.join(text)


def layer():
    best = {}
    for day, step, row in rows():
        for technique in step['attack']:
            best.setdefault(technique, []).append((row['after']['level'], row['after']['rule'], f"{DAYS[day]}, step {step['id']}: {step['name']}"))
    techniques = []
    for technique, seen in sorted(best.items()):
        top, rule, _ = max(seen, key=lambda item: item[0])
        color = '#e8ff63' if top >= HIGH and rule in OWN else '#9ddac3' if top >= HIGH else '#bfadf5' if top else '#efb58d'
        techniques.append({'techniqueID': technique, 'color': color, 'score': top, 'showSubtechniques': True,
                           'comment': '\n'.join(f"{name} (level {lvl or 'none'}{f', rule {num}' if num else ''})" for lvl, num, name in seen)})
    return json.dumps({
        'name': 'Blue Team Lab coverage', 'versions': {'attack': '20', 'navigator': '5.1.0', 'layer': '4.5'}, 'domain': 'enterprise-attack',
        'description': 'Techniques used in two recorded attacks and the best alert each one raised in Wazuh.', 'techniques': techniques,
        'legendItems': [{'label': 'High-priority alert from my rules', 'color': '#e8ff63'}, {'label': 'High-priority alert from Wazuh', 'color': '#9ddac3'},
                        {'label': 'Logged, but low priority', 'color': '#bfadf5'}, {'label': 'No alert', 'color': '#efb58d'}],
        'showTacticRowBackground': False, 'selectTechniquesAcrossTactics': True, 'selectSubtechniquesWithParent': False}, indent=1) + '\n'


def dots(marks, left, top, gap):
    """One dot per alert, in the order they fired: grey for normal activity, yellow for the attack."""
    paths = {'.': [], '#': []}
    for index, mark in enumerate(marks):
        column, row = divmod(index, 24)
        paths[mark].append(f'M{left + column * gap:g} {top + row * gap:g}h0')
    return (f'<path d="{"".join(paths["."])}" stroke="#4d5a6b" stroke-width="{gap * .52:g}"/>'
            f'<path d="{"".join(paths["#"])}" stroke="#e8ff63" stroke-width="{gap * .82:g}"/>'), left + (len(marks) - 1) // 24 * gap


def picture():
    result = load('results/day1.json')
    before, after = result['before'], result['after']
    gap, left, top = 11, 48, 170
    first, edge = dots(before['high_in_time_order'], left, top, gap)
    second, _ = dots(after['high_in_time_order'], edge + 84, top, gap)
    return f'''<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1200 500" role="img" aria-labelledby="t d" font-family="ui-sans-serif,system-ui,'Segoe UI',Helvetica,Arial,sans-serif">
<title id="t">The same attack before and after tuning</title>
<desc id="d">Each dot is one high-priority alert. Before: {before['high']:,} alerts, {before['high_attack']} of them about the attack. After: {after['high']} alerts, {after['high_attack']} of them about the attack.</desc>
<rect width="1200" height="500" rx="14" fill="#11161d"/>
<text x="42" y="58" fill="#f3f1f8" font-size="30" font-weight="700">Same attack. Same logs. Every dot is an alarm.</text>
<text x="42" y="112" fill="#bdc1cd" font-size="19">Wazuh alone: <tspan fill="#f3f1f8" font-weight="700">{before['high']:,} alarms</tspan>, {before['high_attack']} about the attack</text>
<text x="1158" y="112" fill="#bdc1cd" font-size="19" text-anchor="end">With my rules: <tspan fill="#f3f1f8" font-weight="700">{after['high']} alarms</tspan>, {after['high_attack']} about the attack</text>
<g fill="none" stroke-linecap="round">{first}{second}</g>
<g font-size="18" fill="#bdc1cd"><circle cx="50" cy="464" r="5" fill="#e8ff63"/><text x="64" y="470">the attack</text>
<circle cx="172" cy="464" r="4" fill="#4d5a6b"/><text x="186" y="470">normal Windows activity</text>
<text x="1158" y="470" text-anchor="end">33 minutes, in the order they fired</text></g>
</svg>
'''


if __name__ == '__main__':
    stale = []
    files = {'coverage/README.md': coverage(), 'coverage/navigator-layer.json': layer(), 'coverage/alerts.svg': picture(), 'coverage/attack.svg': moving()}
    for name, text in (files | {f'ai-analyst/{name}': text for name, text in pictures().items()}).items():
        path = REPO / name
        if '--check' in sys.argv:
            if not path.exists() or path.read_text(encoding='utf-8') != text:
                stale.append(name)
        else:
            path.parent.mkdir(exist_ok=True)
            path.write_text(text, encoding='utf-8', newline='\n')
    sys.exit(f"Out of date, run python tools/report.py: {', '.join(stale)}" if stale else 0)
