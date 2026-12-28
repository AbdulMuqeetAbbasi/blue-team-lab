# Coverage: every attack step and what answered it

Written by [tools/report.py](../tools/report.py) from the [saved test results](../attack-chain/results). **Bold** means level 12 or higher, the level at which Wazuh sends an email by default. Rules from 100200 up are mine, the rest are Wazuh's own.

For a map view, open [navigator-layer.json](navigator-layer.json) in the [ATT&CK Navigator](https://mitre-attack.github.io/attack-navigator/) (Open Existing Layer > Upload from local).

## First attack

High-priority alerts on **13** of 27 steps with Wazuh alone, **23** of 27 with these rules.

| # | Step | ATT&CK | Wazuh alone | With my rules | Rule |
|---|---|---|---|---|---|
| 1 | A disguised program is opened as if it were a document | [T1204.002](https://attack.mitre.org/techniques/T1204/002/), [T1036.002](https://attack.mitre.org/techniques/T1036/002/) | **15** | **15** | 92064 |
| 2 | It connects to the attacker on an unusual port (1234) | [T1571](https://attack.mitre.org/techniques/T1571/) | **15** | **15** | 92104 |
| 3 | It opens a command shell and PowerShell | [T1059.001](https://attack.mitre.org/techniques/T1059/001/), [T1059.003](https://attack.mitre.org/techniques/T1059/003/) | **15** | **15** | 92060 |
| 4 | Documents are collected into Draft.Zip | [T1119](https://attack.mitre.org/techniques/T1119/), [T1560.001](https://attack.mitre.org/techniques/T1560/001/) | none | none |  |
| 5 | The registry is prepared to skip the admin prompt (UAC) | [T1548.002](https://attack.mitre.org/techniques/T1548/002/), [T1112](https://attack.mitre.org/techniques/T1112/) | **12** | **12** | 92305 |
| 6 | PowerShell starts with admin rights, without a prompt | [T1548.002](https://attack.mitre.org/techniques/T1548/002/) | **14** | **14** | 92062 |
| 7 | A tool kit is downloaded | [T1105](https://attack.mitre.org/techniques/T1105/) | **14** | **14** | 92212 |
| 8 | Files are wiped with SDelete | [T1070.004](https://attack.mitre.org/techniques/T1070/004/) | 6 | **12** | 100219 |
| 9 | A fake Java service is installed | [T1543.003](https://attack.mitre.org/techniques/T1543/003/), [T1036.004](https://attack.mitre.org/techniques/T1036/004/) | 5 | 5 | 61138 |
| 10 | An encoded command is hidden in the registry | [T1027.011](https://attack.mitre.org/techniques/T1027/011/) | none | **14** | 100216 |
| 11 | A shortcut is placed in the startup folder | [T1547.009](https://attack.mitre.org/techniques/T1547/009/), [T1547.001](https://attack.mitre.org/techniques/T1547/001/) | **14** | **14** | 92226 |
| 12 | A fake accesschk.exe collects saved passwords | [T1555.003](https://attack.mitre.org/techniques/T1555/003/), [T1036.005](https://attack.mitre.org/techniques/T1036/005/) | none | **13** | 100218 |
| 13 | A private key is exported | [T1552.004](https://attack.mitre.org/techniques/T1552/004/) | 6 | **12** | 100212 |
| 14 | Password hashes are dumped by code injected into LSASS | [T1003.002](https://attack.mitre.org/techniques/T1003/002/), [T1055](https://attack.mitre.org/techniques/T1055/) | **12** | **14** | 100211 |
| 15 | The screen is recorded | [T1113](https://attack.mitre.org/techniques/T1113/) | **14** | **14** | 91803 |
| 16 | The clipboard is read | [T1115](https://attack.mitre.org/techniques/T1115/) | 4 | 8 | 100214 |
| 17 | Keystrokes are recorded | [T1056.001](https://attack.mitre.org/techniques/T1056/001/) | 4 | **14** | 100213 |
| 18 | Files are packed into OfficeSupplies.7z | [T1560.001](https://attack.mitre.org/techniques/T1560/001/) | **14** | **14** | 92212 |
| 19 | The archive leaves through a web folder (WebDAV) | [T1048.003](https://attack.mitre.org/techniques/T1048/003/) | none | **13** | 100226 |
| 20 | The domain is searched for other computers | [T1018](https://attack.mitre.org/techniques/T1018/) | 6 | 6 | 92103 |
| 21 | PowerShell runs remotely on a second computer | [T1021.006](https://attack.mitre.org/techniques/T1021/006/) | **14** | **14** | 91823 |
| 22 | PsExec starts the attacker's program there | [T1021.002](https://attack.mitre.org/techniques/T1021/002/), [T1569.002](https://attack.mitre.org/techniques/T1569/002/), [T1078](https://attack.mitre.org/techniques/T1078/) | **12** | **13** | 100221 |
| 23 | That program calls the attacker again and again | [T1571](https://attack.mitre.org/techniques/T1571/), [T1071](https://attack.mitre.org/techniques/T1071/) | none | **13** | 100224 |
| 24 | Files are packed with a password | [T1560.001](https://attack.mitre.org/techniques/T1560/001/) | 6 | **12** | 100225 |
| 25 | Files are wiped again | [T1070.004](https://attack.mitre.org/techniques/T1070/004/) | 6 | **12** | 100219 |
| 26 | After a restart, the fake Java service runs by itself | [T1543.003](https://attack.mitre.org/techniques/T1543/003/) | none | **12** | 100215 |
| 27 | At the next sign-in, the hidden registry command runs | [T1547.001](https://attack.mitre.org/techniques/T1547/001/), [T1059.001](https://attack.mitre.org/techniques/T1059/001/) | **12** | **13** | 100217 |

## Second attack

High-priority alerts on **8** of 25 steps with Wazuh alone, **8** when the rules from the first attack met this one unseen, and **17** after I wrote rules for what was missed.

| # | Step | ATT&CK | Wazuh alone | Unseen test | After the lessons | Rule |
|---|---|---|---|---|---|---|
| 1 | A shortcut starts PowerShell code hidden inside a web page file | [T1204.002](https://attack.mitre.org/techniques/T1204/002/), [T1564.004](https://attack.mitre.org/techniques/T1564/004/), [T1059.001](https://attack.mitre.org/techniques/T1059/001/) | 4 | 4 | **14** | 100227 |
| 2 | The code checks that it is not in an analyst's virtual machine | [T1497.001](https://attack.mitre.org/techniques/T1497/001/) | 4 | 4 | 4 | 91838 |
| 3 | A malicious library is unpacked with certutil | [T1140](https://attack.mitre.org/techniques/T1140/), [T1105](https://attack.mitre.org/techniques/T1105/) | 6 | 6 | **12** | 100228 |
| 4 | The library is set to start at every sign-in | [T1547.001](https://attack.mitre.org/techniques/T1547/001/) | none | none | **13** | 100229 |
| 5 | PowerShell keeps calling the attacker over HTTPS | [T1071.001](https://attack.mitre.org/techniques/T1071/001/), [T1573](https://attack.mitre.org/techniques/T1573/) | none | none | **13** | 100234 |
| 6 | The library gets a false file date | [T1070.006](https://attack.mitre.org/techniques/T1070/006/) | none | none | **12** | 100232 |
| 7 | Antivirus and installed programs are listed | [T1518.001](https://attack.mitre.org/techniques/T1518/001/), [T1518](https://attack.mitre.org/techniques/T1518/) | 6 | 6 | 6 | 91835 |
| 8 | Computer, domain, user and running programs are listed | [T1082](https://attack.mitre.org/techniques/T1082/), [T1033](https://attack.mitre.org/techniques/T1033/), [T1057](https://attack.mitre.org/techniques/T1057/), [T1106](https://attack.mitre.org/techniques/T1106/) | 4 | 4 | 4 | 91829 |
| 9 | The registry is prepared to skip the admin prompt (UAC) | [T1548.002](https://attack.mitre.org/techniques/T1548/002/), [T1112](https://attack.mitre.org/techniques/T1112/) | **12** | **14** | **14** | 100216 |
| 10 | PowerShell starts with admin rights, without a prompt | [T1548.002](https://attack.mitre.org/techniques/T1548/002/) | **14** | **14** | **14** | 92062 |
| 11 | A password tool is hidden in WMI and downloaded | [T1047](https://attack.mitre.org/techniques/T1047/), [T1027](https://attack.mitre.org/techniques/T1027/), [T1105](https://attack.mitre.org/techniques/T1105/) | **12** | **12** | **15** | 100236 |
| 12 | Passwords are taken from LSASS memory | [T1003.001](https://attack.mitre.org/techniques/T1003/001/) | **12** | **12** | **15** | 100237 |
| 13 | A WMI event is set to run hidden PowerShell | [T1546.003](https://attack.mitre.org/techniques/T1546/003/) | **14** | **14** | **14** | 89502 |
| 14 | The domain controller and user IDs are looked up | [T1018](https://attack.mitre.org/techniques/T1018/), [T1033](https://attack.mitre.org/techniques/T1033/) | 6 | 6 | 6 | 92103 |
| 15 | The attacker enters the domain controller with a stolen password | [T1021.006](https://attack.mitre.org/techniques/T1021/006/), [T1078.002](https://attack.mitre.org/techniques/T1078/002/) | none | none | none |  |
| 16 | The password tool is copied to the domain controller | [T1570](https://attack.mitre.org/techniques/T1570/) | 6 | 6 | **12** | 100235 |
| 17 | The domain's master key (krbtgt) is stolen | [T1003.001](https://attack.mitre.org/techniques/T1003/001/) | **12** | **12** | **15** | 100237 |
| 18 | The mailbox is read through Outlook | [T1114.001](https://attack.mitre.org/techniques/T1114/001/) | 10 | 10 | 10 | 91845 |
| 19 | Files are copied together and zipped | [T1074.001](https://attack.mitre.org/techniques/T1074/001/), [T1560.002](https://attack.mitre.org/techniques/T1560/002/) | 10 | 10 | 10 | 91846 |
| 20 | The archive is sent to a private OneDrive | [T1567.002](https://attack.mitre.org/techniques/T1567/002/) | **12** | **12** | **12** | 92038 |
| 21 | Files are wiped by a tool that runs only in memory | [T1070.004](https://attack.mitre.org/techniques/T1070/004/), [T1620](https://attack.mitre.org/techniques/T1620/) | none | none | none |  |
| 22 | After a restart, WMI starts the hidden PowerShell as SYSTEM | [T1546.003](https://attack.mitre.org/techniques/T1546/003/) | 6 | 6 | **13** | 100231 |
| 23 | At sign-in the library starts and calls the attacker | [T1218.011](https://attack.mitre.org/techniques/T1218/011/), [T1547.001](https://attack.mitre.org/techniques/T1547/001/), [T1071.001](https://attack.mitre.org/techniques/T1071/001/) | 6 | 6 | **13** | 100230 |
| 24 | A golden ticket is forged with the stolen key | [T1558.001](https://attack.mitre.org/techniques/T1558/001/) | none | none | **15** | 100236 |
| 25 | A new account is created on another computer | [T1136.001](https://attack.mitre.org/techniques/T1136/001/), [T1021.006](https://attack.mitre.org/techniques/T1021/006/) | **12** | **12** | **12** | 92040 |
