# Blue Team Lab

[![Rules tested in Wazuh](https://github.com/AbdulMuqeetAbbasi/blue-team-lab/actions/workflows/test-rules.yml/badge.svg)](https://github.com/AbdulMuqeetAbbasi/blue-team-lab/actions/workflows/test-rules.yml)

**One attack, followed from the first click to the fix.** I replayed a recorded attack through Wazuh and Splunk, worked out what
happened, wrote the rules that were missing, and checked which Active Directory settings and network walls would have stopped it.
Then I let an AI read the alarms, and attacked the AI.

By [Abdul Muqeet Abbasi](https://github.com/AbdulMuqeetAbbasi), BS Cyber Security, Islamabad.

[![Moving picture of the same attack three times. Wazuh alone: 2,099 alarms. With my rules: 105 alarms. Added up in Splunk: 2 cases to open.](coverage/attack.svg)](https://abdulmuqeetabbasi.github.io/projects/soc-lab.html#replay)

**[Play it yourself](https://abdulmuqeetabbasi.github.io/projects/soc-lab.html#replay):** watch the attack arrive, then judge six
real alarms and see how you do.

| | Wazuh alone | With my rules | Added up in Splunk |
|---|---|---|---|
| **What an analyst opens** | 2,099 alarms | 105 alarms | **2 cases** |
| **About normal Windows activity** | 2,007 | 6 | none |
| **Attack steps noticed, of 27** | 13 | **23** | not counted |

I wrote these while studying this attack. Against [a second attack they had never seen](attack-chain#the-test-that-mattered), my
Wazuh rules cut the noise again but noticed nothing extra. That score is published too, with what I changed.

[![My Splunk dashboard: 196,081 events, 2 cases to open, risk per computer and the signals behind each case](splunk/dashboard-top.png)](splunk)

## Hearsay: an AI that shouldn't believe what it reads

An attacker decides part of what is in a log. So they can leave a message there for the AI that reads it. I built an AI analyst, attacked it
that way, and fixed it.

[![The same alarm three times. The AI says attack. With one hidden line it says harmless. With my defence it says attack again.](hearsay/story.svg)](hearsay)

| | Tricks that fooled the AI | Attack alarms closed |
|---|---|---|
| **AI alone** | 130 of 160 (81%) | the AI would have closed them |
| **With my defence** | 10 of 280 (4%) | |
| **With a safety check that is not AI** | | **0** |

The model runs on a laptop, without sending a log anywhere. Half of the test was a [second attack it had never seen](hearsay).
There is a [live mode for Wazuh](hearsay#the-tool) that survives crashes and floods of alarms. **[How Hearsay works, and where it falls short](hearsay)**

## The attack, step by step

| The attacker... | How it is noticed | What stops it |
|---|---|---|
| **Gets in** with a program disguised as a document, or a [Word macro](office-macro-detection) | [Office macro rules](office-macro-detection), and Wazuh's own | Block programs from Downloads |
| **Calls home** to be controlled from outside | [Repeated-call rules](attack-chain/rules/lessons.xml) | [Firewall between zones](network-design), documented traffic only |
| **Hides and stays** in the registry, a fake service and the startup folder | [Hidden PowerShell playbook](playbooks/hidden-powershell.md) | No local admin rights for users |
| **Steals passwords** from memory, or [from the network](active-directory) | [One question separates theft from a false alarm](investigation#two-identical-alerts-one-real-theft) | [LLMNR off, SMB signing required](active-directory#the-fixes) |
| **Moves** to a second computer with a stolen password | [PsExec and remote PowerShell rules](attack-chain/rules/intrusion.xml) | [Block PC-to-PC traffic](network-design#where-the-design-falls-short), a gap I found in my own design |
| **Takes the files** in a locked archive | [Files leaving playbook](playbooks/files-leaving.md) | [Storage kept out of reach](network-design), a web proxy |

## Where to look

| If you have... | Read |
|---|---|
| 2 minutes | [The investigation](investigation): what happened, how I know, what I would do first |
| 5 minutes | [The Splunk cases](splunk): 16 weak signals, risk points, and the mistake it found in my own report |
| 5 more minutes | [Hearsay](hearsay): how hidden messages fooled an AI analyst, and what stopped them |
| 5 more minutes | [The unseen test](attack-chain#the-test-that-mattered): where my own rules failed, and what I changed |
| 10 minutes | [Active Directory](active-directory) and [network design](network-design): the weak spots and the fixes |
| Wazuh or Splunk | [The rules](attack-chain/rules), [the searches](splunk/app/blue_team_lab/default), [playbooks](playbooks) and [ATT&CK coverage](coverage) |

## What is real here

- The attack is a **public recording of a staged exercise** (MITRE's APT29 scenario), not a company incident.
- The alerts are **Wazuh's own answers**. GitHub replays 783,367 recorded events after every rule change and compares the numbers.
- The Splunk cases are **Splunk's own answers**, run on my computer and [saved here](splunk/results.json). GitHub does not repeat
  that part, because it would have to accept Splunk's licence.
- The AI's answers are **all saved**, [every single one](hearsay/results). The [rules of that test](hearsay/PLAN.md) were written before it ran.
- The recording, my Active Directory lab and my network design are **three separate setups**. What connects them is the
  attack: each part answers one of its steps.
- The pages say where the work falls short, including the parts that do not flatter me.

**Used:** Wazuh, Splunk (SPL, dashboards), a local AI model (llama.cpp, Qwen), Sysmon, Windows event logs, MITRE ATT&CK, Active Directory, PowerShell, Python, Docker, GitHub Actions, GNS3.
[Credits](THIRD_PARTY.md).
