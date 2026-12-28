# Hidden PowerShell

**Alerts:** 100216, 100217, 100110 to 100112. **Why it matters:** encoding hides the command from people, not from Windows.

## 1. Is it real?

Decode it first. It is Base64 of UTF-16 text:

```powershell
[Text.Encoding]::Unicode.GetString([Convert]::FromBase64String('PASTE-HERE'))
```

This only shows the text. **Never run the result,** and never put `iex` in front of it.

| Points to an attack | Points to harmless |
|---|---|
| Downloads something, or turns off certificate checks | Calls a script in a company folder |
| Started by Word, Excel, `control.exe` or `WmiPrvSE.exe` | Started by a management tool you know |
| Stored in the registry or a startup folder | Same command on hundreds of computers |

## 2. How far did it get?

- What did that process start or download (Sysmon events 1, 3, 11)?
- Windows logs the decoded script in event 4104. Read that instead of guessing.
- Search the registry value and the first 40 encoded characters on every other computer.

## 3. Contain

1. Cut the computer off if anything was downloaded or an unknown address was called.
2. Remove what restarts it: Run keys, startup folder, services, scheduled tasks, WMI event subscriptions. Take a copy first.

## 4. Close

Harmless: ask the owner to stop encoding it. If they cannot, lower the alert for that exact command and parent program.
