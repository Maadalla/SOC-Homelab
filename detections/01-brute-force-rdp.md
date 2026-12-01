# Detection 01 — Brute force on RDP, then successful logon

| | |
|---|---|
| **MITRE ATT&CK** | [T1110.001 — Brute Force: Password Guessing](https://attack.mitre.org/techniques/T1110/001/) |
| **Attacker** | Kali 192.168.50.30 |
| **Target** | DC `corp.maadalla.local` 192.168.50.10, RDP (3389) |
| **Key events** | 4625 (failed logon) → 4624 (success), Logon Type 10 (RDP) |
| **Severity** | High if a 4624 follows (compromise); Medium if only failures |

---

## 1. What the attack is, and why it works

**Brute force / password guessing** means trying many passwords against an account until one
works. It works whenever an account has a weak password and there's **no lockout policy** (or a
weak one), because nothing stops the attacker from guessing over and over. RDP exposed to the
network gives them something to guess against.

> **Vocabulary — get this right on your CV, it's a common interview trap:**
> - **Brute force** = many passwords vs **one** account. (This lab.) `T1110.001`
> - **Password spraying** = **one** common password vs **many** accounts, to dodge lockout. `T1110.003`
> - **Credential stuffing** = reusing username/password pairs leaked from another breach. `T1110.004`
>
> My first draft called this "credential stuffing" — it isn't. Precise language is part of the job.

## 2. How I ran it

My original command tried a single password once, which is not a brute force. The correct form
uses a **wordlist** so Hydra actually guesses repeatedly:

```bash
# From Kali. -l = one username, -P = a list of passwords to try, -t 4 = 4 parallel tries
hydra -l admin.sys -P /usr/share/wordlists/rockyou.txt -t 4 rdp://192.168.50.10
```

To prove the "did they get in?" step, I put the account's real lab password **into** the wordlist
so one guess succeeds:

```bash
# small controlled list so the attack lands in the lab
printf 'Password1\nSummer2026\nFauxMotDePasse123!\n' > spray.txt
hydra -l admin.sys -P spray.txt -t 4 rdp://192.168.50.10
```

> 📸 *Screenshot to add here: the Hydra run, including the green "password found" line.*

## 3. What it created in the logs

Each failed guess writes a **4625**; the one that works writes a **4624**, both with
**Logon Type 10** (RemoteInteractive = RDP) and the Kali IP as the source.

> 📸 *Screenshot to add here: one raw 4625 event in Splunk, so the reader sees the real fields.*

**⚠️ Check your field names first.** Splunk names these differently depending on your setup:

| Concept | Raw Windows field | With the Splunk Add-on for Microsoft Windows |
|---|---|---|
| Account targeted | `Account_Name` | `TargetUserName` / `user` |
| Source IP | `Source_Network_Address` | `src_ip` / `src` |

Run `index=main EventCode=4625 | head 1` and read the real field names off your own event, then
use those below. The queries here use the add-on names — change them if yours differ.

## 4. The detection (SPL), and why it works

A count alone isn't a detection — a senior analyst asks *"over what window?"*. This bins events
into 5-minute windows and fires when one source IP racks up many failures fast:

```spl
index=main EventCode=4625 Logon_Type=10
| bin _time span=5m
| stats count AS failures dc(TargetUserName) AS accounts values(TargetUserName) AS targets
    BY src_ip, _time
| where failures >= 10
| sort - failures
```

**Why each line:**
- `EventCode=4625 Logon_Type=10` — only failed **RDP** logons, so normal typos elsewhere don't match.
- `bin _time span=5m` — groups events into 5-minute buckets, turning "100 fails" into "100 fails *in 5 minutes*", which is what makes it an attack and not a forgetful user.
- `stats ... BY src_ip` — one row per attacker IP; `dc(TargetUserName)` counts distinct accounts (tells brute force, one account, apart from spraying, many).
- `where failures >= 10` — the threshold that separates noise from attack. Tune it to your environment.

### The step that matters most — did they succeed?

Failures are noise; a **success from the same IP that was just failing** is an incident:

```spl
index=main (EventCode=4625 OR EventCode=4624) Logon_Type=10
| stats count(eval(EventCode=4625)) AS fails
        count(eval(EventCode=4624)) AS success
        values(TargetUserName) AS accounts
    BY src_ip
| where fails >= 10 AND success >= 1
```

A row here means: this IP failed many times **and then logged in**. That's a likely compromised
account — escalate immediately.

## 5. Make it a real alert

Save the first search as a **scheduled alert**: every 5 minutes, over the last 5 minutes,
trigger if results > 0. In production the action is an email / ticket to the SOC queue.

> 📸 *Screenshot to add here: Save As → Alert, and the alert in the Triggered Alerts list.*

## 6. False positives & tuning

| False positive | Why it happens | How I'd tune |
|---|---|---|
| A user who forgot their password | A few quick 4625s | Threshold ≥ 10 in 5 min filters this out |
| A service account with a stale saved password | Repeated fails from an app server | Allow-list that host/account |
| Vuln scanner or admin tool | Bursts of auth from a known IP | Exclude known scanner IPs |

Tuning is the real SOC skill: too sensitive and you drown in false alerts (alert fatigue); too
loose and you miss the attack. You document the threshold and why you chose it.

## 7. Response — what an L1 analyst does next

1. **Confirm**: is there a 4624 success from the attacker IP? (compromise vs attempt)
2. **Contain**: disable the targeted account, block the source IP at the firewall.
3. **Investigate**: what did that session do after logging in? (new processes, 4720/4728?)
4. **Recommend**: enforce an account lockout policy, remove RDP from the DC, require MFA.
5. **Report**: write it up — see [../reports/incident-001.md](../reports/incident-001.md).
