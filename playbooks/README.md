# Playbooks: what to do when an alert fires

Each one fits on a page and follows the same order: is it real, how far did it get, contain, close. They grew out of the
[investigation](../investigation), where the first question turned out to be the hardest one.

| Alert | Playbook |
|---|---|
| 100210, 100211, 92403: something opened LSASS | [Stolen passwords](stolen-passwords.md) |
| 100220, 100221, 92650, 91823: a program was started from another computer | [Attacker moving between computers](moving-between-computers.md) |
| 100225, 100226: files packed with a password or sent to a web folder | [Files leaving](files-leaving.md) |
| 100216, 100217, 100111: hidden or encoded PowerShell | [Hidden PowerShell](hidden-powershell.md) |
| 100240, 100241, 100242: a strange domain sign-in or ticket | [Domain logins](domain-logins.md) |

Searches are written for the Wazuh dashboard.
