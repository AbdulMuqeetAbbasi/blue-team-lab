# Network design: how far would this attack get?

The [investigated attack](../investigation) moved freely: one PC could reach the next, and both could call the attacker on
any port. This is my design for a three-building network that assumes a PC will be broken into and limits what that is worth.

**[Try it in your browser](https://abdulmuqeetabbasi.github.io/projects/network-security.html):** pick where you landed and
what you want, and see where the design stops you.

> A design built in GNS3, not a live company network. The attack did not run through it. The table below compares the two
> on paper.

## Five zones, one rule

Nothing crosses from one zone to another unless a documented application needs it.

| Zone | Who gets in |
|---|---|
| Users | Devices that pass 802.1X at the switch port |
| Servers and DMZ | Documented application traffic, through the firewall |
| CCTV and phones | Their own networks, away from user PCs |
| Management | Network administrators, on a protected path |
| Storage | Approved servers only, on its own network |

## The attack against this design

| Attacker's step | What the design does | Result |
|---|---|---|
| Calls home on port 1234 | No documented application uses it | **Stopped** at the firewall |
| Second computer calls home on port 8443 | Same | **Stopped** at the firewall |
| Sends files out through a web folder on port 80 | Web traffic looks normal to a port rule | **Not stopped** without a web proxy |
| Second attack calls home on port 443 | Same, and it is encrypted | **Not stopped** without a web proxy |
| Runs programs on a second PC (PsExec, remote PowerShell) | Both PCs sit in the user zone, so the firewall never sees it | **Not stopped.** See below |
| Reaches the domain controller from a user PC | Sign-in traffic has to pass, remote PowerShell does not | **Stopped** if the rule lists ports, not just addresses |
| Goes for the storage | User PCs have no route to it | **Stopped** |

## Where the design falls short

Holding my own design against a real attack recording showed two gaps:

1. **PC to PC inside one zone.** A firewall between zones cannot see two PCs talking inside the same one, and that is how
   this attacker moved. The fix is on the PCs and switches: Windows Firewall blocking incoming SMB (445) and WinRM (5985)
   on user PCs, or private VLANs so user ports cannot reach each other at all.
2. **Theft over normal web ports.** Port rules allow 80 and 443 for everybody. The fix is to force web traffic through a
   proxy that blocks bare IP addresses and unknown sites. Until then, detection has to cover it, which is what
   [rule 100226](../attack-chain/rules/intrusion.xml) does for web folders.

802.1X does not help in this case either. It keeps unknown devices out, and this attacker was on a known one.

## What stops each trick on the local network

| Trick | Control |
|---|---|
| Plug in an unknown device | 802.1X: no identity, no access |
| Hand out fake network settings | DHCP snooping: only trusted ports may answer |
| Pretend to be the gateway | Dynamic ARP Inspection: claims that do not match are dropped |
| Hop between networks | VLANs with a firewall rule between every zone |
| Take over the switches | Management kept off user networks |

The [LLMNR attack](../active-directory) from the Active Directory part is not on this list on purpose. None of these controls
stop it. It has to be turned off in Windows.
