"""Turn the public APT29 day 1 recording back into the events a Windows agent would send.

The recording is apt29_evals_day1_manual.zip from OTRF Security-Datasets (MIT licence):
https://github.com/OTRF/Security-Datasets/tree/master/datasets/compound/apt29/day1
It is not copied into this repository. The checksum makes sure everybody tests the same file.
"""
import hashlib
import html
import json
import re
import sys
import zipfile
from datetime import datetime, timedelta
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / 'tools'))
from wazuh_lab import event_xml  # noqa: E402

SHA256 = '98a073140860560d70080ace9142961be4f64b4862bae892d62d0f254d0fdbe5'
# Fields the log collector added. Everything else belongs to the event itself.
COLLECTOR = {'@timestamp', '@version', 'host', 'port', 'tags', 'AccountName', 'AccountType', 'ActivityID', 'Category', 'Channel', 'Domain',
             'EventID', 'EventReceivedTime', 'EventTime', 'EventType', 'ExecutionProcessID', 'Hostname', 'Keywords', 'Message', 'Opcode',
             'OpcodeValue', 'ProviderGuid', 'RecordNumber', 'RelatedActivityID', 'Severity', 'SeverityValue', 'SourceModuleName',
             'SourceModuleType', 'SourceName', 'Task', 'ThreadID', 'UserID', 'Version'}
LEVEL = {1: 5, 2: 4, 3: 3, 4: 2, 5: 1}  # collector severity -> Windows level


def text(value):
    """Undo two changes made when the recording was exported: escaped < > & and one badly encoded character."""
    value = html.unescape(str(value))
    return value.replace('\u00e2\u20ac\u00ae', '\u202e')  # the right-to-left override in the payload's file name


def read(path):
    data = Path(path).read_bytes()
    if hashlib.sha256(data).hexdigest() != SHA256:
        sys.exit(f'{path} is not the recording these results were made with (checksum differs).')
    with zipfile.ZipFile(path) as archive:
        name = next(n for n in archive.namelist() if n.endswith('.json'))
        with archive.open(name) as lines:
            for line in lines:
                yield json.loads(line)


def utc(event):
    if event.get('UtcTime'):
        return event['UtcTime'].replace(' ', 'T') + 'Z'
    local = datetime.fromisoformat(event['EventTime'])  # the computers were set to UTC-4
    return (local + timedelta(hours=4)).isoformat() + 'Z'


def message(event):
    data = {name: text(value) for name, value in event.items() if name not in COLLECTOR and value is not None}
    words = text(event.get('Message') or '')
    if event['EventID'] == 7045:  # the collector overwrote this event's own AccountName
        account = re.search(r'Service Account:\s*(.+)', words)
        data['AccountName'] = account.group(1).strip() if account else '-'
    audit = event['Channel'].lower() == 'security'
    system = {'provider': event['SourceName'], 'event_id': event['EventID'], 'version': event.get('Version') or 0,
              'level': 0 if audit else LEVEL.get(event.get('SeverityValue'), 4), 'task': event.get('Task') or 0,
              'keywords': hex(int(event.get('Keywords') or 0) & 0xFFFFFFFFFFFFFFFF), 'time': utc(event), 'record': event['RecordNumber'],
              'pid': event.get('ExecutionProcessID') or 0, 'tid': event.get('ThreadID') or 0,
              'channel': 'Security' if audit else event['Channel'], 'computer': event['Hostname']}
    xml = event_xml(system, data)
    return {'Message': words[:max(0, 60000 - len(xml.encode()))][:20000], 'Event': xml}


def key(event):
    """Computer, log and record number: how the results point at one event."""
    channel = 'Security' if event['Channel'].lower() == 'security' else event['Channel']
    return event['Hostname'].split('.')[0], channel, int(event['RecordNumber'])
