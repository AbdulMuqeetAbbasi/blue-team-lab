# Investigation: from one click to stolen files in 13 minutes

A user opened what looked like a document. Thirteen minutes later their files were leaving the network, and within
another minute the attacker was running commands on a second computer. This report follows the attack through
the logs, shows what the alerts said at each point, and lists what should have stopped it.

> **What this is.** The logs are a public recording of a staged attack: the first day of MITRE's APT29 exercise,
> recorded by [OTRF Security-Datasets](https://github.com/OTRF/Security-Datasets). No real company was attacked.
> The analysis, the timeline and the rules are mine. Times are UTC on 2 May 2020.

| | |
|---|---|
| **Verdict** | Real attack. Passwords and files stolen, two computers controlled |
| **Severity** | Critical |
| **First sign** | 02:55:56, a level 15 alert in the first second |
| **Files left** | 03:08:50 to 03:10:23 |
| **Computers** | SCRANTON (first), NASHUA (second) |
| **Account** | `pbeesly`, used on both computers |
| **Evidence** | 196,081 events from 4 computers, 33 minutes |

## The main finding: it was not missed, it was buried

Wazuh's own rules raised a level 15 alert the moment the fake document was opened. In the same 33 minutes they also
raised **2,007 high-priority alerts about normal Windows activity**, against 92 about the attack. That is 22 false alarms for
every real one. The recording starts together with the attack, so here the first real alarms sat on top. On a working day, the
analyst would already be sitting in front of a queue full of the other kind.

So the first fix was not another detection. It was [four small tuning rules](../attack-chain/rules/tuning.xml) that
bring those 2,007 down to 7. The new detections came second.

## What happened

| Time | Computer | What the attacker did | What proves it | Alert level, before → after |
|---|---|---|---|---|
| 02:55:56 | SCRANTON | Got the user to open a program disguised as a document | A hidden character flips the file name: `cod.3aka3.scr`, a program, is shown as `rcs.3aka3.doc` | 15 → 15 |
| 02:55:59 | SCRANTON | Connected out to `192.168.0.5:1234` | Sysmon event 3 from that program | 15 → 15 |
| 02:56:18 | SCRANTON | Collected documents into `Draft.Zip` | Sysmon event 11 | none → none |
| 02:58:44 | SCRANTON | Got admin rights without a prompt | A registry change, then `sdclt.exe` → `control.exe` → PowerShell with high integrity | 14 → 14 |
| 03:02:04 | SCRANTON | Wiped its first files with SDelete | Three SDelete commands | 6 → **12** |
| 03:04:15 | SCRANTON | Installed a fake Java service | System event 7045, `javamtsup` | 5 → 5 |
| 03:04:23 | SCRANTON | Hid an encoded command in the registry, and a shortcut in the startup folder | Sysmon events 13 and 11 | none → **14** |
| 03:04:34 | SCRANTON | Ran a fake `accesschk.exe` that wrote a file called `passwordsDB` | The program names no publisher. The real one says Sysinternals | none → **13** |
| 03:04:57 | SCRANTON | Exported a private key | A `.pfx` file written by PowerShell | 6 → **12** |
| 03:05:16 | SCRANTON | Injected code into LSASS and dumped password hashes | See [below](#two-identical-alerts-one-real-theft) | 12 → **14** |
| 03:05:53 | SCRANTON | Recorded the screen, clipboard and keystrokes | PowerShell script logs (event 4104) | 14 → 14 |
| 03:08:50 | SCRANTON | Sent `OfficeSupplies.7z` out through a web folder on `192.168.0.4` | Five `rundll32.exe davclnt.dll` starts | none → **13** |
| 03:09:23 | SCRANTON | Ran PowerShell on NASHUA from a distance | `Invoke-Command -ComputerName` in the script log | 14 → 14 |
| 03:11:39 | NASHUA | Started its own program with PsExec and a stolen password | `PSEXESVC.exe` starts `C:\Windows\Temp\python.exe` | 12 → **13** |
| 03:15:05 | NASHUA | Called `192.168.0.4:8443` 348 times in under 3 minutes | Sysmon event 3 | none → **13** |
| 03:16:19 | NASHUA | Packed files into a password-protected archive | The RAR command line | 6 → **12** |
| 03:19:14 | SCRANTON | Came back after a restart through the fake service | Sysmon event 1 | none → **12** |
| 03:21:27 | SCRANTON | Came back at sign-in through the shortcut | PowerShell reads the registry and runs what it finds | 12 → **13** |

All 27 steps, with the exact log record behind each one: [steps.json](../attack-chain/day1/steps.json).

## Two identical alerts, one real theft

Both computers raised the same alarm: PowerShell opened LSASS, the process that guards passwords, with full rights.

| | SCRANTON, 03:05:16 | NASHUA, 03:09:29 |
|---|---|---|
| LSASS opened with full rights | Yes | Yes |
| Called from code in memory, not a file | Yes | Yes |
| Other programs opened in the same second | 9 | 33 |
| **Thread inside LSASS that belongs to no file** (Sysmon event 8) | **Yes** | **No** |
| What it really was | **Password theft** | `Get-Process -IncludeUserName`, a list of running programs |

Everything in the alert itself is the same. One extra event decides it: a thread that starts inside LSASS, in memory that
belongs to no file (`StartModule: -`), means somebody's code is running in there. Opening LSASS does not.

The start address matters, because Windows starts threads there too. When SCRANTON restarted at 03:18:34, `csrss.exe` started
one in LSASS and in 92 other programs, all from Windows' own `KERNELBASE.dll`. My first version of this page said that any
thread was proof. [Searching the same logs in Splunk](../splunk) showed me that it is not.

Reporting both as password theft would have been wrong. NASHUA still belongs to the attack, because the attacker ran that
list. But the hashes were taken on SCRANTON, so that is where the password reset starts. The rule's text says "check for
password theft" for this reason, and the [playbook](../playbooks/stolen-passwords.md) opens with this question.

MITRE's [published plan](https://github.com/center-for-threat-informed-defense/adversary_emulation_library/tree/master/apt29)
for the exercise confirms it: code injected into LSASS to dump password hashes.

## What I would do, in order

**First 15 minutes**
1. Cut SCRANTON and NASHUA off the network, but leave them on. Memory holds evidence.
2. Block `192.168.0.4` and `192.168.0.5` at the firewall, then search every computer for both addresses.
3. Disable `pbeesly` and end its sessions. Changing the password alone leaves open sessions working.

**First day**

4. Reset every account that signed in to SCRANTON or NASHUA, admins first.
5. Revoke the exported certificate. A new password does not fix a stolen key.
6. Reinstall both computers. The attacker left at least two ways back in, and wiped files that could show more.
7. Find out what was in `OfficeSupplies.7z`, `working.zip` and the RAR file, and tell whoever owns that data.

**What would have stopped it earlier**

| Step | Fix | Where |
|---|---|---|
| Fake document opened | Block `.scr` files and programs from Downloads | Windows policy |
| Calls to ports 1234 and 8443 | Allow only documented traffic out | [Network design](../network-design) |
| Stolen password used on a second computer | No shared admin rights, no admin sign-ins on ordinary PCs | [Active Directory](../active-directory) |
| PC-to-PC remote control | Block SMB and WinRM between user PCs | [Network design](../network-design#where-the-design-falls-short) |

## Indicators

| Type | Value |
|---|---|
| SHA-256 of the fake document | `0DF38A55D940F498478EB03683C94D4584236E100125B526A67650BA54DF4AE4` |
| Control servers | `192.168.0.5:1234`, `192.168.0.5:443`, `192.168.0.4:80`, `192.168.0.4:443`, `192.168.0.4:8443` |
| Service | `javamtsup` |
| Registry | `HKLM\SOFTWARE\Javasoft`, value `value Supplement` |
| Startup | `hostui.lnk`, `hostui.bat`, `hostui.exe` |
| Files | `Draft.Zip`, `OfficeSupplies.7z`, `working.zip`, `C:\Windows\Temp\python.exe` |

The addresses are private lab addresses. In a real case they would go to a threat intelligence lookup.

## What the logs cannot tell

- What was inside the archives. Sysmon records that a file was written, not its contents.
- Which passwords were taken. The thread shows code inside LSASS, not what it copied, so every account on that computer counts as stolen.
- How the file reached the user. The recording starts when it is opened.
- Four steps still raise no high-priority alert: the first zip, the service installation (level 5, caught when the
  service starts), the clipboard (level 8) and the search for other computers (level 6). All four are common in normal work,
  and I would rather keep them searchable than wake somebody up for them.
