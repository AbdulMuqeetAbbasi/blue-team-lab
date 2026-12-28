# Catching Office macros that start PowerShell

Word, Excel and Outlook rarely have a good reason to start PowerShell. Malicious macros often do it, so it is a
strong early warning. These three Wazuh rules read Sysmon process events (Event ID 1) and rank what they find.

**Result:** 16 test events replayed through Wazuh 4.14.1. All 8 that should alert did, and all 8 harmless ones stayed quiet.

[![The rules demo: an encoded PowerShell command started by Word](rules-demo.png)](https://abdulmuqeetabbasi.github.io/projects/soc-lab.html#try)

Try the rules in your browser: [Fire the rules](https://abdulmuqeetabbasi.github.io/projects/soc-lab.html#try)

## The rules

| Rule | Level | Fires when an Office app starts PowerShell and... | MITRE ATT&CK |
|---|---|---|---|
| 100110 | 12 | nothing else is known yet | T1059.001, T1204.002 |
| 100112 | 13 | the command downloads a file or script | T1059.001, T1105 |
| 100111 | 14 | the command is encoded to hide what it does | T1059.001, T1027 |

## The part that needed care

PowerShell accepts short forms of `-EncodedCommand`, such as `-enc`, `-ec` and `/e`. The harmless `-Encoding utf8`
starts the same way. Rule 100111 therefore needs a long encoded block after the switch, so
`Out-File report.txt -Encoding utf8` does not reach level 14.

## Test events

| Event | Wazuh's answer |
|---|---|
| Word, encoded command | Alert, level 14 (rule 100111) |
| Word, download command | Alert, level 13 (rule 100112) |
| Word, script from a share | Alert, level 12 (rule 100110) |
| Excel, shortened switch and hidden window | Alert, level 14 (rule 100111) |
| OneNote, one-letter switch | Alert, level 14 (rule 100111) |
| Outlook, iwr alias in PowerShell 7 | Alert, level 13 (rule 100112) |
| PowerPoint, lower-case path | Alert, level 12 (rule 100110) |
| Excel, where -Encoding is not an encoded command | Alert, level 12 (rule 100110) |
| Administrator, Start menu | Quiet |
| Word, print helper | Quiet |
| Management agent, encoded command | Quiet |
| A program whose name ends in winword.exe | Quiet |
| A folder called winword.exe | Quiet |
| Word, help page in a browser | Quiet |
| PowerShell editor, opened by a user | Quiet |
| A network event, not a process start | Quiet |

## What an analyst does next

1. Decode the command and note any address or file name in it.
2. Check whether the download worked, and which other machines contacted the same address.
3. Find the document that started it, who opened it, and who else received it.
4. If it matches a known company template script, close it and write down why.

## Run it yourself

Needs Docker and Python 3.

```sh
docker pull wazuh/wazuh-manager:4.14.1
python office-macro-detection/run_in_wazuh.py
```

It starts a temporary Wazuh server with no network access, replays the events, and removes the server afterwards.

## Limits

- The events are samples written for this test, not recordings from a company network.
- The rules use the program name, so a renamed copy of PowerShell would be missed. Matching Sysmon's `OriginalFileName` is the next step.
- Office starting `cmd.exe`, `wscript.exe` or `mshta.exe` is not covered yet.
