# Stolen passwords (LSASS)

**Alerts:** 100210, 100211, 92403. **Why it matters:** LSASS holds the passwords of everybody signed in to that computer.

## 1. Is it real?

Opening LSASS is not proof. A script that lists running programs raises the same alert.

| Check | Points to theft | Points to harmless |
|---|---|---|
| Was a thread started inside LSASS (rule 92403, Sysmon event 8)? | Yes, and `StartModule` is `-`: it belongs to no file | No, or it starts from `KERNELBASE.dll` during a restart |
| Which program opened it? | Unknown, unsigned, or in a user or temporary folder | Antivirus or a known monitoring agent |
| Was a `.dmp` file written in the same minute (Sysmon event 11)? | Yes | No |
| What did the same PowerShell process run (event 4104)? | `sekurlsa`, `lsadump`, `MiniDump` | `Get-Process` |

```
agent.name:"PC-NAME" AND data.win.system.eventID:(8 OR 10 OR 11 OR 4104)
```

## 2. How far did it get?

- Who was signed in to that computer? Every one of those accounts counts as stolen.
- Where did those accounts sign in afterwards (event 4624, type 3 or 10)?

## 3. Contain

1. Cut the computer off the network. Leave it on, because memory holds evidence.
2. Disable the accounts, end their sessions, then reset the passwords. Admins first.
3. If a domain admin was signed in, or this is a domain controller, call it a domain-wide incident now. The `krbtgt`
   password then has to be reset twice.

## 4. Close

Harmless: write down which program it was and why it opened LSASS, and add a narrow exception for that exact program and
access right. Never for the whole rule.
