# Active Directory: how one weak password becomes the whole network

In the [investigated attack](../investigation), a stolen password was enough to take over a second computer. This part
shows how such passwords get stolen inside a Windows domain, what each theft leaves in the logs, and which setting stops it.

I built the domain and ran the attacks myself, on an isolated network of three virtual machines:

| Machine | Role |
|---|---|
| Windows Server 2022 | Domain controller |
| Windows 11 Enterprise | An ordinary user's PC |
| Kali Linux | The attacker, plugged into the same network |

The weaknesses were left in on purpose: weak passwords, no forced SMB signing on the PC, and users with local admin rights.

## Attack, trace, fix

| Attack | What it did in my lab | What gives it away | What stops it |
|---|---|---|---|
| **LLMNR poisoning** | A mistyped share name made Windows ask the whole network for help. Kali answered and received the user's login hash. The weak password cracked in under a second | A PC sends its login to an address that is not a server | Turn off LLMNR and NetBIOS name lookup |
| **SMB relay** | An admin's login, sent from the server to Kali, was passed on to the Windows 11 PC, which then gave up its local password hashes. Nothing needed cracking | Rule 100240: the built-in Administrator signs in with NTLM from an unexpected address | Require SMB signing on every computer |
| **Kerberoasting** | Any signed-in user can ask for a service account's ticket. I took one away and cracked its password offline | Rule 100241: a service ticket with old RC4 encryption | Long random service passwords (gMSA), AES only |
| **AS-REP roasting** | One account handed out a crackable ticket to anybody who asked, without signing in at all | Rule 100242: a ticket given out without a password check | Keep pre-authentication on |
| **Password in plain sight** | A password was written in an account's description, which every user can read | Nothing. Reading the directory is normal | Never store passwords there |

The rules are in [ad-attacks.xml](rules/ad-attacks.xml).

## Why the relay worked on one machine and not the other

This is the whole lesson in two lines. From the scan before the attack:

```
Windows 11 PC       Message signing enabled but not required    <- can be relayed to
Domain controller   Message signing enabled and required        <- cannot
```

"Enabled" sounds safe and is not. If signing is not *required*, the attacker simply does not sign. The relay then ran like
this (names, keys and hashes removed):

```
(SMB): Received connection from LAB/Administrator, connection will be relayed
(SMB): Authenticating connection from LAB/ADMINISTRATOR against smb://<Windows 11 PC> SUCCEED
Dumping local SAM hashes
Done dumping SAM hashes
```

Microsoft says Windows 11 Enterprise 24H2 requires signing by default. The scan shows this PC did not, and I have not
found out why. The takeaway is the useful part: **check the setting, do not trust the default.**

```powershell
Get-SmbServerConfiguration | Select-Object RequireSecuritySignature
```

## The fixes

| Fix | Where to set it |
|---|---|
| LLMNR off | Group Policy: Computer Configuration > Administrative Templates > Network > DNS Client > *Turn off multicast name resolution* |
| SMB signing required | Group Policy: Computer Configuration > Windows Settings > Security Settings > Local Policies > Security Options > *Microsoft network server: Digitally sign communications (always)*, and the same for *network client* |
| No shared local admin password | Windows LAPS |
| Admins stay off ordinary PCs | A separate admin account, blocked from signing in to user PCs |
| Service accounts that cannot be cracked | Group managed service accounts (gMSA) |

Two quick searches find the weak accounts before an attacker does:

```powershell
Get-ADUser -Filter 'ServicePrincipalName -like "*"' -Properties PasswordLastSet    # can be Kerberoasted
Get-ADUser -Filter 'DoesNotRequirePreAuth -eq $true'                               # can be AS-REP roasted
```

## How far the proof goes

- **All five attacks worked in my lab,** and I have the screenshots. They are not published here, because they show the
  lab's hashes and passwords. For the relay I started the admin's login by hand, and the passwords were weak on purpose,
  so the speed of cracking says nothing about a good password.
- **The rules were tested on written events, not on logs from this lab,** because the lab had no Wazuh server. The events
  follow Microsoft's description of each log entry: [3 attacks and 5 harmless look-alikes](test-events.json), all answered
  correctly. The rules also stayed quiet on every normal sign-in in the [recorded attacks](../attack-chain).
- **The fixes are recommendations.** I have not yet switched them on and run the attacks again.
- **Rule 100241 only sees RC4.** Since April 2026, Windows updates make domain controllers use AES unless an account says
  otherwise. That makes an RC4 ticket more suspicious, but an attacker who asks for AES gets past this rule. A decoy service
  account that nobody should ever use would catch both.

## Sources

- [MITRE ATT&CK T1557.001: Name Resolution Poisoning and SMB Relay](https://attack.mitre.org/techniques/T1557/001/)
- [MITRE ATT&CK T1558.003: Kerberoasting](https://attack.mitre.org/techniques/T1558/003/)
- [Microsoft: control SMB signing behavior](https://learn.microsoft.com/windows-server/storage/file-server/smb-signing)
- [Microsoft: Kerberos RC4 changes, 2026](https://support.microsoft.com/topic/1ebcda33-720a-4da8-93c1-b0496e1910dc)
