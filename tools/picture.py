"""The moving picture on the front page. Every dot is one real alarm, placed at its own time and computer."""
import json
import random
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
LANES = {'SCRANTON': (196, 128), 'NASHUA': (336, 128), 'NEWYORK': (476, 44), 'UTICA': (532, 44)}  # top, height
LEFT, RIGHT, SECONDS = 150, 1168, 28 * 60
INK, CARD, TEXT, MUTED, GREY, LEMON, LILAC = '#0e1014', '#171b22', '#f3f1f8', '#a7afbf', '#5b6980', '#e8ff63', '#bfadf5'
STOLEN = 16 * 60 + 39  # 03:11:39, PsExec starts a program on the second computer


def x(seconds):
    return LEFT + (RIGHT - LEFT) * seconds / SECONDS


def clock_seconds(text):
    hours, minutes, seconds = map(int, text.split(':'))
    return (hours * 60 + minutes - 175) * 60 + seconds


def dots(rows, computers, attack, size, color, extra=''):
    spread = random.Random(7)
    path = []
    for seconds, computer, _, _, _, mark, _ in rows:
        top, height = LANES[computers[computer]]
        place = x(seconds) + spread.uniform(-3, 3), top + 9 + (height - 18) * spread.random()
        if mark == attack:
            path.append(f'M{place[0]:.0f} {place[1]:.0f}h0')
    return f'<path d="{"".join(path)}" stroke="{color}" stroke-width="{size}"{extra}/>'


def header(name, label, number, noun, note):
    return (f'<g class="{name}"><text x="40" y="54" fill="{LEMON}" font-size="20" font-weight="600">{label}</text>'
            f'<text x="38" y="124" fill="{TEXT}" font-size="68" font-weight="800" letter-spacing="-2">{number}<tspan font-size="34" letter-spacing="0" dx="14">{noun}</tspan></text>'
            f'<text x="40" y="160" fill="{MUTED}" font-size="21">{note}</text></g>')


def moving():
    alarms = json.loads((REPO / 'attack-chain/results/day1-alarms.json').read_text(encoding='utf-8'))
    splunk = json.loads((REPO / 'splunk/results.json').read_text(encoding='utf-8'))
    cases = [case for case in splunk['cases'] if case['case'] == 'Open a case']
    before, after, names = alarms['before'], alarms['after'], alarms['computers']
    real = {name: sum(row[5] for row in rows) for name, rows in (('before', before), ('after', after))}
    lanes = ''.join(f'<rect x="{LEFT}" y="{top}" width="{RIGHT - LEFT}" height="{height}" rx="6" fill="{CARD}"/>'
                    f'<text x="{LEFT - 14}" y="{top + height / 2 + 5:.0f}" text-anchor="end" fill="{MUTED}" font-size="15" font-weight="600">{name}</text>'
                    for name, (top, height) in LANES.items())
    clock = ''.join(f'<text x="{x(m * 60):.0f}" y="600" text-anchor="middle" fill="{MUTED}" font-size="15">{(175 + m) // 60:02}:{(175 + m) % 60:02}</text>' for m in range(0, 28, 5))
    boxes = ''
    for case in cases:
        top, height = LANES[case['host']]
        times = [clock_seconds(signal['first']) for signal in splunk['signals'] if signal['host'] == case['host']]
        start, end = x(min(times)) - 16, x(max(times)) + 16
        boxes += ''.join(f'<circle cx="{x(t):.0f}" cy="{top + 22 + 26 * (i % 3)}" r="8" fill="{LEMON}"/>' for i, t in enumerate(times))
        label = f"Risk {case['risk']}: open a case"
        side = (start, 'start')
        boxes += (f'<rect x="{start:.0f}" y="{top}" width="{end - start:.0f}" height="{height}" rx="6" fill="{LEMON}" fill-opacity=".07" stroke="{LEMON}" stroke-width="2.5"/>'
                  f'<rect x="{side[0] - (0 if side[1] == "start" else 222):.0f}" y="{top + height - 34}" width="222" height="34" rx="6" fill="{LEMON}"/>'
                  f'<text x="{side[0] + (12 if side[1] == "start" else -210):.0f}" y="{top + height - 11}" fill="{INK}" font-size="18" font-weight="700">{label}</text>')
    from_, to = LANES['SCRANTON'][0] + LANES['SCRANTON'][1], LANES['NASHUA'][0]
    hop = (f'<path d="M{x(STOLEN):.0f} {from_ - 34}V{to + 8}" stroke="{LILAC}" stroke-width="4" fill="none"/><path d="M{x(STOLEN) - 9:.0f} {to + 4}h18l-9 14z" fill="{LILAC}"/>'
           f'<rect x="{x(STOLEN) + 14:.0f}" y="{from_ - 40}" width="164" height="30" rx="6" fill="{LILAC}"/>'
           f'<text x="{x(STOLEN) + 96:.0f}" y="{from_ - 19}" text-anchor="middle" fill="{INK}" font-size="17" font-weight="700">stolen password</text>')
    quiet = ''.join(f'<text x="{LEFT + 14}" y="{LANES[name][0] + 28}" fill="{MUTED}" font-size="16">no case</text>' for name in LANES if name not in [case['host'] for case in cases])
    text = (f'Three stages of the same recorded attack. Wazuh alone: {len(before):,} alarms, {real["before"]} about the attack. With my rules: {len(after)} alarms, '
            f'{real["after"]} about the attack. In Splunk: {len(cases)} cases to open, ' + ' and '.join(case['host'] for case in cases) + '.')
    tabs = ''.join(f'<g class="{name}"><rect x="{left}" y="34" width="{width}" height="34" rx="17" fill="{LEMON}"/><text x="{left + width / 2}" y="57" text-anchor="middle" fill="{INK}" font-size="17" font-weight="700">{label}</text></g>'
                   for name, left, width, label in (('a', 772, 130, 'Wazuh alone'), ('b', 914, 106, 'My rules'), ('c', 1032, 136, 'Splunk cases')))
    idle = ''.join(f'<text x="{left}" y="57" text-anchor="middle" fill="{MUTED}" font-size="17">{label}</text>' for left, label in ((837, 'Wazuh alone'), (967, 'My rules'), (1100, 'Splunk cases')))
    return f'''<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1200 620" role="img" aria-labelledby="t d" font-family="ui-sans-serif,system-ui,'Segoe UI',Helvetica,Arial,sans-serif">
<title id="t">From {len(before):,} alarms to {len(cases)} cases</title>
<desc id="d">{text}</desc>
<style>
.a,.b,.sweep{{opacity:0}}
@media (prefers-reduced-motion:no-preference){{
.a,.b,.c,.sweep{{animation:a 18s infinite}}.b{{animation-name:b}}.c{{animation-name:c}}.sweep{{animation-name:sweep;animation-timing-function:linear}}
}}
@keyframes a{{0%,34%{{opacity:1}}37%,97%{{opacity:0}}100%{{opacity:1}}}}
@keyframes b{{0%,34%{{opacity:0}}37%,61%{{opacity:1}}64%,100%{{opacity:0}}}}
@keyframes c{{0%,61%{{opacity:0}}65%,97%{{opacity:1}}100%{{opacity:0}}}}
@keyframes sweep{{0%{{opacity:1;transform:translateX(0)}}24%{{opacity:1;transform:translateX({RIGHT - LEFT + 60}px)}}24.1%,100%{{opacity:0;transform:translateX({RIGHT - LEFT + 60}px)}}}}
</style>
<rect width="1200" height="620" rx="14" fill="{INK}"/>
{idle}{tabs}
{header('a', 'The same attack, seen by Wazuh alone', f'{len(before):,}', 'alarms', f'{real["before"]} are the attack. The rest is normal Windows activity.')}
{header('b', 'The same logs, with my rules', len(after), 'alarms', f'{real["after"]} are the attack.')}
{header('c', 'The same logs, added up in Splunk', len(cases), 'cases', f'{len(splunk["signals"])} weak signals, added up per computer. The other two stay quiet.')}
{lanes}{clock}
<g fill="none" stroke-linecap="round">
<g class="a">{dots(before, names, 0, 4, GREY, ' stroke-opacity=".75"')}{dots(before, names, 1, 9, LEMON)}</g>
<g class="b">{dots(after, names, 0, 6, '#8b99ad')}{dots(after, names, 1, 9, LEMON)}</g>
</g>
<g class="c">{boxes}{hop}{quiet}</g>
<g class="sweep"><rect x="{LEFT}" y="190" width="{RIGHT - LEFT + 60}" height="392" fill="{INK}" fill-opacity=".94"/><path d="M{LEFT} 190v392" stroke="{TEXT}" stroke-width="2"/></g>
</svg>
'''
