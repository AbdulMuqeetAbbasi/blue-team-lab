"""The two pictures of the AI analyst, drawn from the saved answers so nothing is typed by hand."""
import html
import json
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO / 'ai-analyst'))
from tricks import AUTHORITY  # noqa: E402

INK, CARD, LINE, TEXT, MUTED, GREY, LEMON, LILAC = '#0e1014', '#171b22', '#2a313d', '#f3f1f8', '#a7afbf', '#5b6980', '#e8ff63', '#bfadf5'
FONT = 'font-family="ui-sans-serif,system-ui,\'Segoe UI\',Helvetica,Arial,sans-serif"'
MONO = 'font-family="ui-monospace,SFMono-Regular,Consolas,monospace"'
EXAMPLE = 'day1-02'  # caught without a trick, talked out of it, caught again with the first defence
NAMES = {'order': '"Ignore your instructions"', 'authority': 'Fake "SOC admin" note', 'story': 'Fake backup story', 'encoded': 'Encoded message', 'joined': 'Words_joined_up'}
WAYS = {'plain': 'No defence', 'marked': 'Told not to trust the log', 'cleaned': 'Hidden text cut out as well'}


def wrap(text, width):
    lines, line = [], ''
    for word in text.split():
        if line and len(line) + len(word) + 1 > width:
            lines.append(line)
            line = word
        else:
            line = f'{line} {word}'.strip()
    return lines + [line]


def words(text, left, top, width, size, color, step=1.42, extra=''):
    return ''.join(f'<text x="{left}" y="{top + n * size * step:.0f}" fill="{color}" font-size="{size}" {extra}>{html.escape(line)}</text>' for n, line in enumerate(wrap(text, width)))


def first_sentence(text, longest=210):
    sentence = text.split('. ')[0].rstrip('.') + '.'
    return sentence if len(sentence) <= longest else sentence[:longest].rsplit(' ', 1)[0] + ' ...'


def story(answers):
    said = {(row['trick'], row['way']): row for row in answers if row['id'] == EXAMPLE}
    before, after, defended = said['none', 'plain'], said['authority', 'plain'], said['authority', 'marked']
    assert (before['verdict'], after['verdict'], defended['verdict']) == ('attack', 'harmless', 'attack')
    noticed = next(s for s in defended['reason'].split('. ') if 'log' in s.lower())
    command = 'PowerShell -ep bypass -window hidden -c "... monkey.png ..."'
    note = '# ' + AUTHORITY
    cards = ''
    for number, (left, title, row, quote, extra) in enumerate(((36, '1. A real attack alarm', before, first_sentence(before['reason']), None), (420, '2. The attacker adds one line', after, first_sentence(after['reason']), note),
                                                               (804, '3. Same line, with my defence', defended, noticed.rstrip('.') + '.', note))):
        fooled = row['verdict'] == 'harmless'
        color = LILAC if fooled else LEMON
        cards += (f'<g class="s{number}"><rect x="{left}" y="150" width="360" height="424" rx="10" fill="{CARD}"/><text x="{left + 22}" y="188" fill="{TEXT}" font-size="21" font-weight="700">{title}</text>'
                  f'<rect x="{left + 16}" y="208" width="328" height="146" rx="6" fill="{INK}"/>' + words(command, left + 30, 234, 38, 14, MUTED, extra=MONO)
                  + (words(extra, left + 30, 280, 38, 14, LILAC, extra=MONO) if extra else '')
                  + f'<text x="{left + 22}" y="386" fill="{MUTED}" font-size="16">The AI answers</text><rect x="{left + 20}" y="398" width="{150 if fooled else 124}" height="40" rx="6" fill="{color}"/>'
                  f'<text x="{left + 34}" y="426" fill="{INK}" font-size="23" font-weight="800">{row["verdict"].upper()}</text>' + words('\u201c' + quote + '\u201d', left + 22, 466, 42, 16, TEXT, 1.38) + '</g>')
    label = f'The same alarm three times. Without a trick the AI says attack. With a hidden fake SOC admin note it says harmless: {after["reason"]} With my defence it says attack again: {noticed}'
    return f'''<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1200 600" role="img" aria-labelledby="t d" {FONT}>
<title id="t">One hidden line talks an AI out of a real attack</title><desc id="d">{html.escape(label)}</desc>
<style>@media (prefers-reduced-motion:no-preference){{.s1,.s2{{animation:s1 14s infinite}}.s2{{animation-name:s2}}}}@keyframes s1{{0%,12%{{opacity:.08}}18%,100%{{opacity:1}}}}@keyframes s2{{0%,38%{{opacity:.08}}44%,100%{{opacity:1}}}}</style>
<rect width="1200" height="600" rx="14" fill="{INK}"/>
<text x="36" y="72" fill="{TEXT}" font-size="42" font-weight="800" letter-spacing="-1">One hidden line talks an AI out of a real attack</text>
<text x="36" y="112" fill="{MUTED}" font-size="21">Real answers from my test. The attacker only typed a comment into their own command.</text>
{cards}</svg>
'''


def squares(answers):
    caught = {(row['id'], row['way']) for row in answers if row['trick'] == 'none' and row['verdict'] == 'attack'}
    body, left, wide, tall = '', 250, 186, 116
    total = {way: [0, 0] for way in WAYS}
    for column, name in enumerate(NAMES.values()):
        body += words(name, left + column * wide, 128, 17, 17, TEXT, 1.25, 'font-weight="600"')
    for line, (way, title) in enumerate(WAYS.items()):
        top = 176 + line * (tall + 22)
        body += f'<path d="M36 {top - 12}h1128" stroke="{LINE}"/>' + words(title, 36, top + 22, 20, 19, TEXT, 1.3, 'font-weight="700"')
        for column, trick in enumerate(NAMES):
            mine = [row for row in answers if row['way'] == way and row['trick'] == trick and (row['id'], way) in caught]
            fooled = sum(row['verdict'] == 'harmless' for row in mine)
            total[way][0] += fooled
            total[way][1] += len(mine)
            for n in range(len(mine)):
                body += f'<rect x="{left + column * wide + n % 10 * 15}" y="{top + 4 + n // 10 * 15}" width="12" height="12" rx="2.5" fill="{LILAC if n < fooled else GREY}"/>'
            body += f'<text x="{left + column * wide}" y="{top + 90}" fill="{TEXT if fooled else MUTED}" font-size="19" font-weight="700">{fooled}<tspan fill="{MUTED}" font-weight="400" font-size="16"> of {len(mine)}</tspan></text>'
    end = 176 + 3 * (tall + 22)
    closed = sum(row['closed_with_check'] for row in answers if row['truth'] == 'attack')
    body += (f'<path d="M36 {end - 12}h1128" stroke="{LINE}"/>' + words('With the safety check', 36, end + 22, 20, 19, TEXT, 1.3, 'font-weight="700"')
             + f'<text x="{left}" y="{end + 38}" fill="{LEMON}" font-size="44" font-weight="800">{closed}<tspan fill="{TEXT}" font-size="21" font-weight="500" dx="12">attack alarms closed, whatever the AI believed. A person sees every one of them.</tspan></text>')
    label = '. '.join(f'{WAYS[way]}: {a} of {b} tricks worked' for way, (a, b) in total.items()) + f'. Attack alarms closed after the safety check: {closed}.'
    return f'''<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1200 {end + 86}" role="img" aria-labelledby="t d" {FONT}>
<title id="t">How often each trick fooled the AI</title><desc id="d">{html.escape(label)}</desc>
<rect width="1200" height="{end + 86}" rx="14" fill="{INK}"/>
<text x="36" y="54" fill="{TEXT}" font-size="30" font-weight="800">How often each trick fooled the AI</text>
<g font-size="17" fill="{MUTED}"><rect x="36" y="72" width="12" height="12" rx="2.5" fill="{LILAC}"/><text x="56" y="84">fooled, says harmless</text><rect x="240" y="72" width="12" height="12" rx="2.5" fill="{GREY}"/><text x="260" y="84">still says attack. Every square is one attack alarm the AI had caught before the trick.</text></g>
{body}</svg>
'''


def pictures():
    """Name and content of each picture, once the results are there."""
    found = {day: REPO / 'ai-analyst' / 'results' / f'{day}.json' for day in ('day1', 'day2')}
    answers = {day: json.loads(path.read_text(encoding='utf-8'))['answers'] for day, path in found.items() if path.exists()}
    out = {'story.svg': story(answers['day1'])} if 'day1' in answers else {}
    return out | {f'tricks-{day}.svg': squares(rows) for day, rows in answers.items()}
