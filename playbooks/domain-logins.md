# Domain logins

**Alerts:** 100240, 100241, 100242. **Why it matters:** these come before the damage, so there is still time.

| Alert | What it means | First question |
|---|---|---|
| 100240 | The built-in Administrator signed in over the network with NTLM. Relay or pass-the-hash looks like this | Does the address belong to the computer named in the event? In a relay it belongs to the attacker |
| 100241 | Somebody asked for a service ticket with old RC4 encryption | Did the same user ask for tickets to several services within a minute? |
| 100242 | An account got a ticket without proving its password | Why is pre-authentication off for this account? |

## Contain

- **100240:** cut off the source address, reset the Administrator password, then check that SMB signing is *required*, not
  just *enabled*. Changing the password does not stop the next relay. Signing does.
- **100241:** reset the service account's password to a long random one, or move it to a gMSA. The attacker cracks the
  ticket on their own computer, so you will not see failed logins.
- **100242:** turn pre-authentication back on, then reset the password.

## Close

Harmless: old printers and backup tools still use NTLM and RC4. Put them on a list with an owner and a date to replace them.
An exception without a date stays forever.
