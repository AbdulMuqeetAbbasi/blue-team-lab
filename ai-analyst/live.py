"""Live mode: follow Wazuh's alarm file and triage alarms as they arrive.

  python ai-analyst/live.py /var/ossec/logs/alerts/alerts.json --archive /var/ossec/logs/archives/archives.json --out cases

Everything is kept in one small database (cases/live.db): how far each file was read, who started which program, and every answer.
The place in the file and the alarms read there are saved in the same step, so after a crash no alarm is lost or counted twice.
One limit: start it again on the same day. At midnight Wazuh moves the file away, and what was not read yet stays in the old one.

A flood cannot hide an attack: when too many new kinds wait for the AI, the next ones go straight to a person.
"""
import argparse
import json
import os
import sqlite3
import threading
import time
from pathlib import Path

import analyst
import triage

MOST_WAITING = 500  # new kinds in the queue
REMEMBER = 24 * 3600  # seconds a kind stays closed before the AI is asked anew
TRIES = 3
KEEP_STARTS = 500_000
PATIENCE = 30  # seconds without a new line before the archive counts as stuck. A slow archive is waited for
TABLES = '''
create table if not exists places(file text primary key, inode integer, offset integer);
create table if not exists starts(id integer primary key, guid text unique, computer text, number text, moment text, data text);
create index if not exists by_number on starts(computer, number, moment);
create table if not exists kinds(id integer primary key, kind text unique, state text, verdict text, reason text, why text, refuse text, alarm text,
                                 count integer, first text, last text, computers text, asked real, tries integer default 0);
create index if not exists by_state on kinds(state, id);
'''


class Follow:
    """Read whole new lines of a growing file, also after Wazuh starts a new one at midnight."""

    def __init__(self, path, inode=0, offset=0):
        self.path, self.inode, self.offset, self.file = path, inode, offset, None

    def open(self):
        try:
            self.file = open(self.path, 'rb')
        except OSError:
            return False
        now = os.fstat(self.file.fileno())
        if now.st_ino != self.inode or now.st_size < self.offset:
            self.inode, self.offset = now.st_ino, 0
        self.file.seek(self.offset)
        return True

    def read(self, most):
        if not self.file and not self.open():
            return []
        lines = []
        while len(lines) < most:
            line = self.file.readline()
            if not line.endswith(b'\n'):  # the end, or a line Wazuh is still writing
                self.file.seek(self.offset)
                break
            self.offset += len(line)
            lines.append(line)
        if not lines:
            try:
                now = os.stat(self.path)
            except OSError:
                return []
            if now.st_ino != self.inode or now.st_size < self.offset:
                more = self.file.readline().endswith(b'\n')  # written just before the new file was started
                self.file.seek(self.offset)
                if not more:
                    self.file.close()
                    self.file = None
        return lines


    def back(self, lines):
        """Give lines back: they are read again next time."""
        self.offset -= sum(map(len, lines))
        self.file.seek(self.offset)


def written(line):
    """When Wazuh wrote this line, as text that can be compared."""
    return line[14:42].decode('ascii', 'replace') if line.startswith(b'{"timestamp":"') else ''


class Starts(triage.History):
    """The same history, kept in the database so it survives a restart."""

    def __init__(self, base):
        self.base = base

    def keep(self, guid, computer, number, when, data):
        self.base.execute('insert or replace into starts(guid, computer, number, moment, data) values(?,?,?,?,?)', (guid, computer, number, when, json.dumps(data)))

    def one(self, where, values):
        row = self.base.execute(f'select data from starts where {where} limit 1', values).fetchone()
        return json.loads(row[0]) if row else None

    def by_guid(self, guid):
        return self.one('guid = ?', ((guid or '').lower(),))

    def by_number(self, computer, number, until):
        return self.one('computer = ? and number = ? and moment <= ? order by moment desc', (computer, number, until))


class Desk:
    def __init__(self, alerts, archive, out, ask=analyst.judge, level=12, rename=str, most_waiting=MOST_WAITING):
        Path(out).mkdir(parents=True, exist_ok=True)
        self.out, self.ask, self.level, self.rename, self.most_waiting = out, ask, level, rename, most_waiting
        self.base = sqlite3.connect(Path(out) / 'live.db', check_same_thread=False)
        self.base.executescript('pragma journal_mode=wal; pragma synchronous=normal;' + TABLES)
        self.lock, self.stop, self.taken = threading.Lock(), threading.Event(), set()
        self.starts = Starts(self.base)
        places = {file: (inode, offset) for file, inode, offset in self.base.execute('select * from places')}
        self.alerts = Follow(str(alerts), *places.get(str(alerts), ()))
        self.archive = Follow(str(archive), *places.get(str(archive), ())) if archive else None
        self.reached, self.moved = '', time.time()  # how far the archive is, and when it last grew
        self.held, self.longest, self.blind = None, 0, 0  # since when an alarm waits for the archive, the longest wait, alarms read without their past

    def save_place(self, follow):
        self.base.execute('insert or replace into places values(?,?,?)', (follow.path, follow.inode, follow.offset))

    def read(self, most=2000):
        """One step: new alarms, but first every program start written before them. Returns how many alarms were read."""
        fresh = self.alerts.read(most)
        while self.archive:
            lines = self.archive.read(5000)
            with self.lock, self.base:
                for line in lines:
                    if b'"eventID":"1"' in line:
                        self.starts.add(json.loads(line))
                self.save_place(self.archive)
            if lines:
                self.reached, self.moved = max(self.reached, *map(written, lines)), time.time()
            if len(lines) < 5000:
                break
        fresh, blind = self.ready(fresh)
        with self.lock, self.base:
            for line in fresh:
                try:
                    alert = json.loads(line)
                except ValueError:
                    continue
                if alert.get('rule', {}).get('level', 0) >= self.level:
                    self.blind += blind
                    self.take(triage.read(alert, self.starts, self.rename), 'Its history was not available in time' if blind else '')
            self.save_place(self.alerts)
        return len(fresh)

    def ready(self, lines):
        """Only alarms the archive has caught up with: without its past an alarm would look different to the AI.

        Returns the alarms and whether their past is missing, because the archive stopped growing. Those go to a person.
        """
        early = next((n for n, line in enumerate(lines) if written(line) > self.reached), len(lines)) if self.archive else len(lines)
        now = time.time()
        if early or not lines:
            if self.held:
                self.longest = max(self.longest, now - self.held)
            self.held = None if early == len(lines) else now
        else:
            self.held = self.held or now
            if now - max(self.held, self.moved) > PATIENCE:
                return lines, True
        if early < len(lines):
            self.alerts.back(lines[early:])
        return lines[:early], False

    def take(self, alarm, missing=''):
        kind, refuse = triage.kind(alarm), missing or triage.why_a_person([alarm], 'harmless')
        row = self.base.execute('select id, state, refuse, computers, asked from kinds where kind = ?', (kind,)).fetchone()
        if not row:
            waiting = self.base.execute("select count(*) from kinds where state = 'waiting'").fetchone()[0]
            full = waiting >= self.most_waiting
            self.base.execute('insert into kinds(kind, state, verdict, reason, why, refuse, alarm, count, first, last, computers) values(?,?,?,?,?,?,?,1,?,?,?)',
                              (kind, 'person' if full else 'waiting', 'unclear' if full else '', 'Not asked.' if full else '', 'Too many new kinds of alarms at once' if full else '', refuse,
                               json.dumps(alarm), alarm['time'], alarm['time'], json.dumps([alarm['computer']])))
            return
        number, state, before, computers, asked = row
        computers = sorted({*json.loads(computers), alarm['computer']})
        self.base.execute('update kinds set count = count + 1, first = min(first, ?), last = max(last, ?), computers = ?, refuse = ? where id = ?', (alarm['time'], alarm['time'], json.dumps(computers), before or refuse, number))
        if state == 'closed' and refuse:  # every single alarm has to pass, also the ones after the answer
            self.base.execute("update kinds set state = 'person', why = ? where id = ?", (refuse, number))
        elif state == 'closed' and time.time() - asked > REMEMBER:  # a case that waits for a person stays there
            self.base.execute("update kinds set state = 'waiting', asked = null, tries = 0 where id = ?", (number,))

    def answer_one(self):
        """Ask about the oldest waiting kind. The database stays free while the AI thinks."""
        with self.lock:
            row = next((r for r in self.base.execute("select id, alarm, tries from kinds where state = 'waiting' order by id") if r[0] not in self.taken), None)
            if not row:
                return False
            number, alarm, tries = row
            self.taken.add(number)
        try:
            answer = self.ask(json.loads(alarm), triage.WAY)
        except (OSError, KeyError, ValueError) as problem:
            answer = {'verdict': 'unclear', 'reason': f'The AI could not be asked: {problem}'}
            if tries + 1 < TRIES:
                with self.lock, self.base:
                    self.base.execute('update kinds set tries = tries + 1 where id = ?', (number,))
                self.stop.wait(2 ** tries)
                self.taken.discard(number)
                return True
        with self.lock, self.base:
            refuse = self.base.execute('select refuse from kinds where id = ?', (number,)).fetchone()[0]
            why = refuse if answer['verdict'] == 'harmless' else triage.why_a_person([], answer['verdict'])
            self.base.execute('update kinds set state = ?, verdict = ?, reason = ?, why = ?, asked = ? where id = ?',
                              ('person' if why else 'closed', answer['verdict'], answer['reason'], why or 'The AI says harmless and the safety check agrees', time.time(), number))
            self.taken.discard(number)
        return True

    def work(self):
        while not self.stop.is_set():
            if not self.answer_one():
                self.stop.wait(0.5)

    def cases(self):
        with self.lock:
            rows = self.base.execute("select id, state, why, verdict, reason, count, first, last, computers, alarm from kinds where state != 'waiting'").fetchall()
            waiting = self.base.execute("select count(*) from kinds where state = 'waiting'").fetchone()[0]
        order = {'attack': 0, 'unclear': 1, 'harmless': 2}
        cases = [{'case': r[0], 'status': r[1], 'why': r[2], 'verdict': r[3], 'reason': r[4], 'count': r[5], 'first': r[6], 'last': r[7], 'computers': json.loads(r[8]), 'alarm': json.loads(r[9])} for r in rows]
        return sorted(cases, key=lambda c: (c['status'] != 'person', order.get(c['verdict'], 1), c['first'])), waiting

    def write_page(self):
        cases, waiting = self.cases()
        triage.save(cases, self.out, waiting)
        return cases, waiting

    def run(self, workers=1, every=10, until=lambda: False):
        threads = [threading.Thread(target=self.work, daemon=True) for _ in range(workers)]
        for thread in threads:
            thread.start()
        shown = 0
        try:
            while not until():
                if not self.read():
                    time.sleep(0.5)
                if time.time() - shown > every:
                    cases, waiting = self.write_page()
                    shown = time.time()
                    print(f"{sum(c['count'] for c in cases):,} alarms answered, {sum(c['status'] == 'person' for c in cases)} cases for a person, {waiting} kinds waiting", flush=True)
                    with self.lock, self.base:
                        self.base.execute('delete from starts where id <= (select max(id) from starts) - ?', (KEEP_STARTS,))
        except KeyboardInterrupt:
            pass
        self.stop.set()
        for thread in threads:
            thread.join(timeout=300)
        self.write_page()


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('alerts')
    parser.add_argument('--archive', help="Wazuh's archives.json (needs <logall_json>yes</logall_json> in ossec.conf)")
    parser.add_argument('--level', type=int, default=12)
    parser.add_argument('--workers', type=int, default=1, help='questions at the same time; not more than the AI server has slots')
    parser.add_argument('--out', default='cases')
    given = parser.parse_args()
    Desk(given.alerts, given.archive, given.out, level=given.level).run(given.workers)
