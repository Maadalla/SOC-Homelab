# 🛡️ AD Attack & Detection Lab — Splunk SIEM + Active Directory + MITRE ATT&CK

A self-built Security Operations Center (SOC) homelab. I stand up an Active Directory
domain, ship its Windows security logs into Splunk, attack it from Kali, and build a
**correlation detection and a scheduled alert** for the attack — the exact daily workflow
of a Tier-1 SOC analyst: **deploy telemetry → simulate a threat → detect it → alert → report.**

Everything runs on an **isolated host-only network** with no route to the internet. Every
host is mine.

> **Why this lab is different from a tutorial:** I didn't just make it "work." I hit real
> failures — a mis-wired virtual switch, a connection-refused forwarder, a service that
> wouldn't start, duplicated events poisoning my counts, an alert that looked broken but
> wasn't — and I diagnosed each one by going to the logs. Those sections are the point.

---

## 📐 Architecture

![AD intrusion detection lab — attack and telemetry data flow across the VMnet2 host-only network](screenshots/00-architecture.png)

<details><summary>Text version of the diagram</summary>

```
            Host-Only network  "VMnet2"   192.168.50.0/24   (no NAT, no bridge, no internet)
   ┌───────────────────────────┬────────────────────────────┬───────────────────────────┐
   │  Windows Server 2022       │   Ubuntu 26.04 LTS         │   Kali Linux              │
   │  Domain Controller         │   Splunk Enterprise 10.6   │   Attacker                │
   │  corp.maadalla.local       │   SIEM / Indexer           │                           │
   │  192.168.50.10             │   192.168.50.20            │   192.168.50.30           │
   │                            │                            │                           │
   │  Universal Forwarder ──────┼──►  TCP 9997 (receiving)   │   NetExec (SMB), Nmap     │
   │  WinEventLog://Security     │     index = main           │   ──► sprays the DC       │
   └───────────────────────────┴────────────────────────────┴───────────────────────────┘
```

</details>

> The editable source is [`screenshots/00-architecture.drawio`](screenshots/00-architecture.drawio) (open at [diagrams.net](https://app.diagrams.net)).

| Role | OS | IP | Key software |
|---|---|---|---|
| **Domain Controller (target)** | Windows Server 2022 | `192.168.50.10` | Active Directory DS, Splunk Universal Forwarder |
| **SIEM (the brain)** | Ubuntu 26.04 LTS | `192.168.50.20` | Splunk Enterprise 10.6 (runs as non-root `splunk` user) |
| **Attacker** | Kali Linux | `192.168.50.30` | NetExec (`nxc`), Nmap |

**Network:** VMware host-only switch, subnet `192.168.50.0/24`, **DHCP disabled** (static IPs — Active Directory depends on stable DNS).

---

## 🧱 Phase 1 — Isolated network

1. VMware → **Virtual Network Editor** (as Administrator) → pick an unused network (VMnet2).
2. Type: **Host-only**. **Uncheck** "Use local DHCP service."
3. Subnet `192.168.50.0`, mask `255.255.255.0`.
4. Attach all three VMs to VMnet2 in their VM settings.

**Why host-only:** I'm running real attacks. Host-only has no uplink to a physical adapter, so attack traffic physically cannot leave the lab. This is network segmentation applied to myself, and it keeps the work safe and legal.

**Why static IPs:** The DC is also the domain's DNS server; AD finds logon and Kerberos through DNS. If an IP moved (which DHCP can do), authentication breaks. Static addressing removes that whole class of failure.

---

## 👑 Phase 2 — Domain Controller (Active Directory)

1. Install Windows Server 2022, set a static IP `192.168.50.10`, DNS → `127.0.0.1`.
2. **Server Manager → Add Roles → Active Directory Domain Services**, then promote to a Domain Controller in a new forest: **`corp.maadalla.local`**.
3. Create an OU (e.g. `Employees`) and test users, including `admin.sys`.
4. Enable RDP to create a realistic service for the attacker to reach. *(In production, RDP on a DC is bad practice — see the incident report's recommendations. I enabled it only to generate telemetry.)*

![Active Directory OU with the admin.sys test user](screenshots/02-ad-users.png)

---

## 🧠 Phase 3 — Splunk SIEM (Ubuntu)

Installed Splunk Enterprise, then set it to run as a dedicated **non-root `splunk` user**:

```bash
sudo chown -R splunk:splunk /opt/splunk
sudo -u splunk /opt/splunk/bin/splunk start --accept-license
```

**Why non-root:** principle of least privilege. Splunk listens on the network; if it were ever compromised while running as root, the attacker owns the box. As `splunk`, the blast radius is limited to that account.

**Enable receiving (so forwarders can send):**
- Web UI `http://192.168.50.20:8000` → **Settings → Forwarding and receiving → Configure receiving → add port 9997**.
- Open the firewall: `sudo ufw allow 9997/tcp`.

![Splunk receiving enabled on port 9997](screenshots/03-splunk-receiving-9997.png)

---

## 📡 Phase 4 — Log ingestion (Universal Forwarder)

Installed the Splunk **Universal Forwarder** on the DC (Local System account, "Windows Event Log" selected), pointing at the indexer `192.168.50.20:9997`.

**The correct input** — the UF reads the Windows Event Log through the logging API, **not** by tailing the raw `.evtx` file. In the app's `inputs.conf`:

```ini
[WinEventLog://Security]
disabled = 0
index = main
```

> ⚠️ **A trap I fell into and fixed:** I initially also had a `[monitor://C:\Windows\System32\winevt\Logs\Security.evtx]` stanza. `.evtx` is a **binary** file, so monitoring it as text produced **duplicate, garbled events** — every security event was ingested twice, from two different `source` values. I found it with `btool`, removed the monitor stanza, and verified the duplicate `source` disappeared. See Troubleshooting #4. **Lesson: a detection is only as trustworthy as its data — I fixed the pipeline before building anything on it.**

**Verify the forwarder is configured correctly** (run on the DC, in PowerShell):

```powershell
# 1. The forwarder service is running
Get-Service SplunkForwarder

# 2. Where it sends — should print "Active forwards: 192.168.50.20:9997"
& "C:\Program Files\SplunkUniversalForwarder\bin\splunk.exe" list forward-server

# 3. The output config (no login needed)
Get-Content "C:\Program Files\SplunkUniversalForwarder\etc\system\local\outputs.conf"

# 4. The inputs it collects (no login needed)
& "C:\Program Files\SplunkUniversalForwarder\bin\splunk.exe" cmd btool inputs list WinEventLog
```

*(The first `list forward-server` call will ask for the forwarder's admin login once.)*

![Forwarder outputs.conf pointing at the indexer on 9997](screenshots/01-forwarder-outputs.png)

**Then verify data is actually arriving (on Splunk):**
```spl
index=main earliest=-15m | stats count by host, sourcetype
```

![Windows security logs arriving in Splunk](screenshots/04-logs-flowing.png)

---

## ⚔️ Phase 5 — Attack & detection

### The attack (Kali → DC, over SMB)

Hydra's RDP module could not complete the connection against modern Windows NLA (`freerdp: The connection failed to establish`), so I used **NetExec (`nxc`) over SMB** — the reliable, realistic way to attack Active Directory. It also generates the same failed-logon telemetry.

![Hydra's RDP module failing to connect](screenshots/tshoot-03-hydra-rdp-failed.png)

**Brute force — many passwords against one account (`admin.sys`):**
```bash
# MITRE ATT&CK: T1110.001 (Brute Force: Password Guessing)
nxc smb 192.168.50.10 -u admin.sys -p spray.txt
```

Each wrong password returns `STATUS_LOGON_FAILURE` (a **4625**); the correct one returns a green `[+]` and writes a **4624** (successful logon).

![NetExec SMB spray: failures then a successful login](screenshots/05-nxc-attack.png)
> ⚠️ Before publishing, blur the cracked password (`pass0809?`) in this image — never ship a real credential, even a lab one.

**Two findings NetExec surfaced on the banner line (worth noting in a report):**
- `signing:True`, `SMBv1:None` — good hardening (SMB signing on, legacy SMBv1 off).
- **`Null Auth:True`** — the DC allows anonymous null-session connections. This is a real hardening gap (restrict anonymous access) and it's what produced an `ANONYMOUS LOGON` 4624 during enumeration — which I later had to filter out of the detection.

### Reading the event like an analyst

A single raw **4625** carries the whole story:
- `Account_Name: admin.sys`, `Logon_Type: 3` (network logon — SMB)
- `Source_Network_Address: 192.168.50.30` (Kali)
- `Logon Process: NtLmSsp`, `Package: NTLM`
- **`Sub Status: 0xC000006A`** = *valid username, wrong password* (if the user didn't exist it would be `0xC0000064`). The log is telling me the attacker is hitting a **real** account.

![Raw 4625 failed-logon event with fields and sub-status](screenshots/06-raw-4625.png)

### The detection (SPL) — correlate failures with a success

A raw count is not a detection. The real signal is **many failures followed by a success from the same source IP** — that's the difference between noise and a compromised account:

```spl
index=main (EventCode=4625 OR EventCode=4624) Source_Network_Address="192.168.50.30" Logon_Type=3 NOT "ANONYMOUS LOGON"
| stats count(eval(EventCode=4625)) AS fails
        count(eval(EventCode=4624)) AS success
        values(Account_Name) AS accounts
    BY Source_Network_Address
| where fails>=2 AND success>=1
```

- `NOT "ANONYMOUS LOGON"` removes the null-session noise (plain-text exclusion — reliable against the multi-value `Account_Name` field).
- `where fails>=2 AND success>=1` — the tunable threshold. Low here because the lab spray is small; in production you'd raise it (e.g. `>=10` in 5 minutes) so one forgetful user doesn't trigger it.

**Result:** one row — `Source=192.168.50.30`, `fails=2`, `success=1`, `accounts=admin.sys`. A brute force that got in.

![Correlated detection: fails, success and account by source IP](screenshots/07-detection-result.png)

### The scheduled alert

Saved the search as a **scheduled alert**: cron `*/5 * * * *` (every 5 minutes), trigger when results > 0, action **Add to Triggered Alerts**.

I verified it actually fires by reading Splunk's own scheduler log — the authoritative source, not the UI:
```spl
index=_internal sourcetype=scheduler savedsearch_name="Brute force succes"
| table _time status result_count | sort -_time
```
Runs at 20:00 and 20:15 returned `result_count=1` (**fired**); the 20:20 run returned `0` (no attack that window — correctly silent). **A good detection is quiet when nothing is wrong.**

![Scheduled alert configuration with 5-minute cron](screenshots/08-alert-config.png)

![Scheduler log proving the alert fired (result_count=1)](screenshots/09-scheduler-proof.png)

> This scheduler record — scheduled runs returning `result_count=1` — is the authoritative
> proof the alert fired. The configured action was **Add to Triggered Alerts**, which only
> writes to the Triggered Alerts list; it does **not** push a 🔔 notification. To get a popup
> or email, you'd add a notification action. "No bell" here is expected behaviour, not a failure.

---

## 🗺️ Detections roadmap

| # | Attack | MITRE | Signal | Status |
|---|---|---|---|---|
| 1 | Brute force → success | [T1110.001](https://attack.mitre.org/techniques/T1110/001/) | many 4625 then 4624, one source IP | ✅ done |
| 2 | Password spraying | [T1110.003](https://attack.mitre.org/techniques/T1110/003/) | one source IP, many distinct accounts | ⬜ planned |
| 3 | Kerberoasting | [T1558.003](https://attack.mitre.org/techniques/T1558/003/) | 4769 RC4 (0x17) | ⬜ planned |
| 4 | New Domain Admin | [T1098](https://attack.mitre.org/techniques/T1098/) | 4720 then 4728/4732 | ⬜ planned |

---

## 🐛 Troubleshooting & lessons (all real)

**1. Splunk server couldn't ping the other VMs — "Destination Host Unreachable."**
The error came from the Ubuntu box itself, before the packet left → an ARP / Layer-2 failure. The Ubuntu adapter was attached to a **different virtual switch** than the others; same IP subnet does **not** mean same network (that's decided by the VMnet, Layer 2, not the IP). *Fix:* moved the adapter to VMnet2. *Lesson: "Host Unreachable" = Layer 2; "Request timed out" = firewall/Layer 3+.*

![Destination Host Unreachable from the Splunk server](screenshots/tshoot-01-vmnet2-ping-fail.png)

**2. Winsock error 10061 (connection refused) from the forwarder.**
"Connection refused" = the packet arrived but nothing was listening on the port. Two things must be true for 9997: Splunk configured to receive on it, **and** `ufw` allowing it. *Fix:* enabled receiving in the UI and `sudo ufw allow 9997/tcp`.

**3. Windows forwarder service wouldn't start (generic SCM error).**
The Service Control Manager error is useless; the real reason lives in `splunkd.log`. Running `splunk.exe start` from the CLI (instead of the service) prints the true cause. *Lesson: the vague top-level alert is never the truth — go to the service's own logs.*

**4. Every event counted twice.**
`stats count by source` showed the same security events under both `WinEventLog:Security` and `C:\Windows\...\Security.evtx`. A leftover `[monitor://...evtx]` input was duplicating (and garbling) everything. *Fix:* found it with `btool inputs list --debug`, deleted the monitor stanza, restarted the forwarder, confirmed the duplicate `source` was gone. *Lesson: fix the data before trusting any count — a threshold on doubled data lies.*

Before (two sources for the same events) → after (one clean source):

![Duplicate .evtx source polluting the data](screenshots/tshoot-04-duplicate-source.png)
![Single WinEventLog:Security source after the fix](screenshots/tshoot-05-duplicate-fixed.png)

**5. "5 minute window" showed no logs.**
That picker option is a **real-time** (live, forward-looking) window, not "the last 5 minutes" of history. *Fix:* use a **relative** range (Last 15 minutes) to search stored events.

**6. "My alert never fired."**
It actually fired — I was reading the alert *definitions* list, not the firings. The scheduler `_internal` log proved runs with `result_count=1`, and the firings were under the 🔔 bell / Triggered Alerts the whole time. *Lesson: verify with the logs before concluding something is broken.*

---

## 🎯 What this demonstrates

- Building and segmenting an isolated enterprise network (host-only, static IPs, AD DNS).
- Standing up a SIEM and a log pipeline with least-privilege and source-side filtering.
- Attacking Active Directory realistically (NetExec/SMB) and reading the resulting Windows security events.
- Writing a **correlation** detection (not a raw count), tuning out noise, and operationalising it as a **scheduled alert** — then proving it fires via internal logs.
- Diagnosing real infrastructure failures from first principles (Layer 2 vs Layer 3, connection-refused, duplicate inputs, real-time vs historical search).

See [detections/01-brute-force-rdp.md](detections/01-brute-force-rdp.md) for the full detection write-up and [reports/incident-001.md](reports/incident-001.md) for the SOC incident report.

---

## 👤 About

Transitioning from web development into cybersecurity, building toward a SOC analyst role and studying for CompTIA Security+. This lab is where I turn theory into hands-on detection skills.

**Author:** Mohamed Maadalla
**GitHub:** [github.com/Maadalla](https://github.com/Maadalla)
**LinkedIn:** _add your URL_

---

*Lab only. Every host is mine, on an isolated host-only network. No system was accessed without authorisation.*
