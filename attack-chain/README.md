# Finding a whole attack, not just one trick

A rule that catches one bad command is easy to show off. The harder question is whether an analyst would notice a full
attack on a normal, noisy day. So I replayed two recorded attacks through a real Wazuh server, event by event, and measured it.

[![Every dot is one high-priority alert. Yellow is the attack.](../coverage/alerts.svg)](../coverage)

## Results

High-priority means level 12 or higher, the level at which Wazuh sends an email by default.

| | Wazuh alone | Rules from the first attack | After the lessons |
|---|---|---|---|
| **First attack:** false alarms | 2,007 | 7 | **6** |
| **First attack:** steps noticed, of 27 | 13 | 23 | **23** |
| **Second attack:** false alarms | 5,848 | **379** (unseen test) | 19 |
| **Second attack:** steps noticed, of 25 | 8 | **8** (unseen test) | 17 |

Every step and its rule: [coverage](../coverage).

## The test that mattered

I wrote the first rules while looking at the first attack, so scoring well on it proves little. For a fair test I froze
the rules, listed the steps of a second attack, and only then ran it.

- **The noise reduction held up.** False alarms fell from 5,848 to 379.
- **The detections did not.** 8 of 25 steps before, 8 of 25 after. This attacker used other tools, and my rules
  looked for the first attacker's habits.

That is the most useful result here. It gave me two lessons:

1. **Ask what a program can do, not what it is called.** My first noise rule listed trusted programs, so every new program was
   noise again. The better rule checks which access was asked for. That works for programs I have never heard of.
2. **Tools change, habits do not.** Calling home hundreds of times, starting from a user folder at sign-in, or giving a file
   a false date does not depend on the tool.

The rules in [lessons.xml](rules/lessons.xml) came from what was missed. The last column shows what they add, but it is no
longer an unseen test, so the honest score for new attacks is the middle one. It is kept in
[day2-unseen.json](results/day2-unseen.json).

## The rules

| File | What it does |
|---|---|
| [tuning.xml](rules/tuning.xml) | 4 rules that quiet normal Windows behaviour, each for one explained case |
| [intrusion.xml](rules/intrusion.xml) | 17 rules for password theft, hiding, moving between computers and stealing files |
| [lessons.xml](rules/lessons.xml) | 13 rules written after the second attack |
| [ad-attacks.xml](../active-directory/rules/ad-attacks.xml) | 3 rules for the [Active Directory attacks](../active-directory) |

Quieted events are lowered to level 3, not deleted. They stay searchable during an investigation.

Each rule also has a written test, and most have a harmless look-alike that must stay quiet: a real Sysinternals tool next to a fake one,
an installer next to an attacker's program. 68 events in total ([60 here](test-events.json), [8 for Active Directory](../active-directory/test-events.json)), all answered correctly.

## Run it yourself

Needs Docker and Python 3.

```sh
docker pull wazuh/wazuh-manager:4.14.1
python attack-chain/run.py tests
```

To replay an attack, download the recording named in [day1/steps.json](day1/steps.json) or [day2/steps.json](day2/steps.json):

```sh
python attack-chain/run.py replay day1 apt29_evals_day1_manual.zip
```

The Wazuh server runs without network access and is removed afterwards. GitHub repeats all of this after every change to
the rules and fails if any number differs from the ones published here.

## Limits

- **Four computers, about 70 minutes in total.** A company has far more kinds of normal, so expect more false alarms and more tuning.
- **"Noticed" means a high-priority alert,** not that somebody would have understood it in time.
- **Faster than real life.** Events are replayed as fast as Wazuh can read them. Rules that count events within ten minutes
  therefore see them closer together than they happened. The repeated calls they caught in the first attack
  really did come that fast: 348 in under three minutes.
- **Some rules are easy to dodge.** Renaming a tool or changing a command gets past rules that read command lines. Rules about
  access rights, parent programs and repeated connections are harder to avoid.

The recordings are public and staged. Credits: [THIRD_PARTY.md](../THIRD_PARTY.md).
