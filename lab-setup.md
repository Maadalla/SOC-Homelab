# Lab setup — and why each choice is the secure one

This page is both the build guide and the reasoning. For a SOC interview you will be asked
"why did you do it that way?" more than "what did you do?", so each step below has a **Why**.

---

## 1. The network: host-only (VMnet2), 192.168.50.0/24

**What:** All three VMs sit on a VMware *host-only* network, not Bridged and not NAT.

**Why:** Host-only means the VMs can talk to each other and to my laptop, but there is **no
route to the physical LAN or the internet**. I'm about to run real attacks (Hydra, Impacket).
On a bridged network those packets would hit my home router and my ISP — which is both unsafe
and, against anything I don't own, illegal. Isolation is the first security control in the lab:
it limits blast radius. This is *network segmentation* (Security+ Domain 3) applied to myself.

**Why it works:** VMware gives a host-only network its own virtual switch with no uplink to a
physical adapter. With no gateway to the outside, there is physically nowhere for an attack
packet to go except another lab VM.

| VM | Role | IP |
|---|---|---|
| Windows Server 2022 | Domain Controller `corp.maadalla.local` | 192.168.50.10 |
| Ubuntu 26.04 | Splunk Enterprise (SIEM) | 192.168.50.20 |
| Kali Linux | Attacker | 192.168.50.30 |

---

## 2. Static IPs (DHCP disabled)

**What:** Each VM has a hand-set static IP; the host-only network's DHCP is off.

**Why:** The Domain Controller is also the domain's **DNS server**. Active Directory finds
everything — domain join, logon, Kerberos — through DNS SRV records that point at the DC's IP.
If that IP changed under the DC (which DHCP can do on a lease renewal), clients would suddenly
fail to resolve the domain and logons would break. The forwarder also points at Splunk by IP
(`192.168.50.20:9997`); a moving target IP would silently break log shipping. Static addressing
removes a whole class of "it worked yesterday" failures.

**Why it works:** AD's dependence on DNS is absolute. Pinning the IPs pins the DNS answers,
so name resolution — and therefore authentication — stays stable.

---

## 3. Windows Server as the Domain Controller

**What:** Promoted Windows Server 2022 to a DC for `corp.maadalla.local`, created an OU and
test users, enabled RDP to give the attacker a service to hit.

**Why:** A DC is the heart of a Windows network — it holds the accounts and authenticates
everyone. It's also attacker gold: compromise the DC and you own the domain. That makes it the
single most important thing a SOC watches, and the richest source of security events (the 4xxx
Event IDs). Enabling RDP on purpose gives me a realistic, noisy attack surface to detect against.

> Note for the write-up: RDP exposed on a DC is **bad practice in production** — I did it only
> to generate attack telemetry. The incident report recommends removing it. Saying this shows
> you know the difference between a lab and a real environment.

---

## 4. Splunk on Ubuntu, running as a non-root `splunk` user

**What:** Installed Splunk Enterprise, then configured it to run as a dedicated unprivileged
`splunk` account instead of `root`.

**Why:** **Principle of least privilege** (Security+ Domain 1). Splunk listens on the network,
so it's exposed. If an attacker ever found a flaw in it, a Splunk running as `root` hands them
the whole box. Running as `splunk` means a compromise is contained to that account's limited
rights. You give a process only the privileges it needs to do its job — no more.

**Why it works:** Linux enforces permissions per user. A process can't exceed the rights of the
user it runs as, so a low-privilege service account is a hard ceiling on what a compromise can do.

---

## 5. The log pipeline: Universal Forwarder → port 9997 → index=main

**What:** Installed the Splunk **Universal Forwarder (UF)** on the DC. It reads the Windows
Security event log and ships it to the indexer at `192.168.50.20:9997`.

**Why a forwarder at all:** The UF is a tiny agent whose only job is to collect logs locally and
send them to Splunk. This is the standard SIEM architecture — agents on the endpoints, one
central indexer that searches everything. It's how a real SOC gets visibility across hundreds of
machines without logging into each one.

**Why port 9997:** That's Splunk's default *receiving* port for forwarders. It only works if
**two** things are true: Splunk is configured to listen on it (Settings → Forwarding and
receiving → Receive data), and the Ubuntu firewall (`ufw`) allows it inbound. When either was
missing I got **Winsock error 10061, connection refused** — see [troubleshooting.md](troubleshooting.md).

### The input stanza (the part my first write-up got wrong)

The UF does **not** tail the raw `Security.evtx` file. It uses a dedicated Windows Event Log
input that reads through the Windows logging API. In `inputs.conf`:

```ini
[WinEventLog://Security]
disabled = 0
index = main
# whitelist limits WHICH event IDs are sent — this is what controls noise & license use
whitelist = 4624,4625,4740,4769,4720,4728,4732,4756
```

**Why the `whitelist` line matters:** monitoring the Security log alone sends *everything* in it.
The `whitelist` filters at the source, so only the events I care about cross the network and use
my Splunk licence. Filtering at the edge instead of after indexing is both cheaper and cleaner.

> **Do this before writing the README:** open your real `inputs.conf` and copy what's actually
> there. Describe what you did, not what you think you did — an interviewer may ask to see it.

---

## 6. The events this lab relies on

Learn these; they come up in interviews and on the exam.

| Event ID | Meaning | Why a SOC cares |
|---|---|---|
| 4624 | Successful logon | The "did they get in?" event |
| 4625 | Failed logon | Brute force / spraying show up as floods of these |
| 4740 | Account locked out | Side effect of brute force; also a DoS signal |
| 4769 | Kerberos service ticket requested | Kerberoasting (watch for RC4 / 0x17) |
| 4720 | User account created | Persistence — a new account appearing |
| 4728 / 4732 / 4756 | Member added to a (security / local / universal) group | Privilege escalation — e.g. added to Domain Admins |

The **Logon Type** inside 4624/4625 tells you *how* they tried: type 10 = RemoteInteractive (RDP),
type 3 = network, type 2 = interactive at the keyboard. For an RDP attack you expect type 10.

---

## Next: the detections

With telemetry flowing, each attack becomes one page in [detections/](detections/). Start with
[01-brute-force-rdp.md](detections/01-brute-force-rdp.md).
