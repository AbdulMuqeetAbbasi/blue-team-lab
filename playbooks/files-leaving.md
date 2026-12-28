# Files leaving

**Alerts:** 100225, 100226. **Why it matters:** this is usually the last step. Minutes count.

## 1. Is it real?

- **Password on an archive:** some teams do this when they email files. Attackers do it so nobody can look inside.
- **Web folder on a bare IP address:** almost never normal. Company servers have names.
- What ran just before? File searches, zipping and wiping in the same half hour make it real.

## 2. How much left?

- Which folder was packed? The command line usually says so.
- Was the archive written, and how long after that did the connection start?
- How much data went to that address? Sysmon does not record sizes, so ask for the firewall or proxy logs.

## 3. Contain

1. Block the address for the whole company, not just this computer.
2. Cut the computer off the network. Leave it on.
3. Copy the archive before anybody cleans up. Attackers wipe it (rule 100219). The password may be in the command line.

## 4. Close

Real: tell the owner of the data and whoever handles legal reporting, with the time and the list of files. Do not guess at
what was inside. Say what is known and what is not.
