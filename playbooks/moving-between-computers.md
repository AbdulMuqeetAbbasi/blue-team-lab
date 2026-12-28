# Attacker moving between computers

**Alerts:** 100220, 100221, 92650, 91823. **Why it matters:** the attacker already has a working password.

## 1. Is it real?

Admins use PsExec and remote PowerShell too. Ask:

- Does this person normally manage this computer, from that computer, at this hour?
- Is there a ticket or a planned change?
- What was started? A program in `C:\Windows\Temp` is a bad sign, a known installer is not.

```
rule.id:(100220 OR 100221 OR 92650 OR 91823)
```

## 2. How far did it get?

- Work **backwards:** which computer did it come from? That one is compromised too, and probably first.
- Work **forwards:** what did the new program start, and which addresses did it call (Sysmon events 1 and 3)?
- Search every computer for the same file hash and the same account.

## 3. Contain

1. Cut off both computers, source and target.
2. Disable the account. If the password was on the PsExec command line, it is also sitting in your logs, so limit who can read them.
3. Block SMB (445) and WinRM (5985) between user PCs. They rarely need it.

## 4. Close

Harmless: agree with the admins on one management computer, and lower the alert only when it comes from there.
