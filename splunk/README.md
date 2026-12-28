# The same attack in Splunk

Wazuh judges one event at a time. That finds the attack, but an analyst still opens a long list of alarms and has to join
them up alone. So I loaded the same recording into Splunk and asked a different question: **which computer has too many odd
things going on at once?**

[![The Splunk dashboard: 196,081 events, two cases to open, risk per computer, what the attacker's programs started, and the attack in order](dashboard.png)](dashboard.png)

| Step | Left to look at |
|---|---|
| Everything Windows and Sysmon logged in 33 minutes | 196,081 events |
| Events that match one of [16 signals](app/blue_team_lab/lookups/signals.csv) | 379 events |
| The same signal on the same computer counted once | 19 signals |
| Computers that pass 100 points **and** show 3 stages of an attack | **2 cases** |

Both cases are the computers that were really attacked. The other two, with 35,906 events between them, raised no signal.

SCRANTON passes 100 points at 03:02:04. The passwords are stolen at 03:05:16 and the files leave at 03:08:50, so an alert
at that moment would still have come in time.

## How it works

A signal is a small search with a name, an attack stage and a number of points. Alone, most prove nothing:

| Signal | Points | What it looks for |
|---|---|---|
| `signal_unusual_folder_connects` | 20 | A program in ProgramData or Temp goes online |
| `signal_admin_without_prompt` | 40 | Admin rights without the usual prompt |
| `signal_lsass_thread` | 50 | Foreign code runs inside the password process |

Then one search adds them up per computer. Each kind counts once, because a hundred copies of one alarm are not a hundred
times worse:

```spl
`signals`
| stats count as events by host signal name tactic risk
| stats sum(risk) as risk dc(tactic) as tactics dc(signal) as signals by host
| eval case=if(risk>=100 AND tactics>=3, "Open a case", "Leave it")
```

This is called risk-based alerting. The signals are in [eventtypes.conf](app/blue_team_lab/default/eventtypes.conf), the
points in [signals.csv](app/blue_team_lab/lookups/signals.csv) and the adding up in
[macros.conf](app/blue_team_lab/default/macros.conf).

## It proved me wrong once

My first report said that a new thread inside LSASS, the process that guards passwords, is proof of theft. This search showed
two of them on SCRANTON:

```spl
`sysmon` EventCode=8 TargetImage="*\\lsass.exe" | table _time SourceImage StartModule
```

| Time | Started by | Code comes from | What it was |
|---|---|---|---|
| 03:05:16 | `powershell.exe` | no file (`-`) | the password theft |
| 03:18:34 | `csrss.exe` | `KERNELBASE.dll` | Windows restarting |

Windows does it too. The proof is a thread whose code belongs to no file. I corrected
[the report](../investigation#two-identical-alerts-one-real-theft) and [the playbook](../playbooks/stolen-passwords.md).

## What this does not prove

- **It is not an unseen test.** I chose the signals, the points and the limit of 100 while knowing this attack. My
  [Wazuh rules met a second attack unseen](../attack-chain#the-test-that-mattered), and that is the fairer score. These have not.
- Four computers and 33 minutes is small. A real company needs its own points and limit.
- Splunk Free cannot run searches on a schedule. The times above are when the points were reached, not when somebody was called.

## Run it yourself

You need Docker with 4 GB of memory free, and the [recording](../attack-chain/day1/steps.json) (14 MB). Splunk Free allows
500 MB a day and this uses 192.

```
python splunk/run.py start --accept-license
python splunk/run.py load apt29_evals_day1_manual.zip
python splunk/run.py check
python splunk/run.py stop
```

`check` runs every search again and compares it with [results.json](results.json). The dashboard opens at
`http://127.0.0.1:8000`, on this computer only. `--accept-license` means that you accept the
[Splunk General Terms](https://www.splunk.com/en_us/legal/splunk-general-terms.html), which is also why GitHub Actions
does not run this part.

To use the searches on your own logs, change the first two lines in
[macros.conf](app/blue_team_lab/default/macros.conf). Field names follow Splunk's own Windows and Sysmon add-ons.
