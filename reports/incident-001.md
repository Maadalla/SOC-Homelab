# Incident Report 001 — RDP brute force against the Domain Controller

*This is the format a real SOC uses. Fill the bracketed values from your own run. Writing these
is a large part of the analyst job, and almost no junior portfolio includes one.*

---

**Incident ID:** INC-001
**Date / analyst:** <date> — <your name>
**Severity:** High
**Status:** Contained (lab)

## Summary
On <date> between <start> and <end>, a host at **192.168.50.30** made **[N]** failed RDP logon
attempts against the account **admin.sys** on the Domain Controller (192.168.50.10), followed by
**one successful logon** from the same IP. This is consistent with a successful password
brute-force attack (MITRE **T1110.001**) resulting in account compromise.

## Timeline (UTC)
| Time | Event | Detail |
|---|---|---|
| <t0> | First 4625 | Failed RDP logon, admin.sys, src 192.168.50.30 |
| <t0+Xm> | Burst of 4625 | [N] failures in [X] minutes, Logon Type 10 |
| <t1> | 4624 | **Successful** logon, admin.sys, same source IP |
| <t1+?> | <any follow-on> | e.g. 4720 / 4728 if persistence followed |

## Indicators of Compromise (IOCs)
- Source IP: `192.168.50.30`
- Targeted account: `admin.sys`
- Logon Type: `10` (RemoteInteractive / RDP)
- Event pattern: many 4625 then 4624 from one IP within [X] minutes

## MITRE ATT&CK
- **T1110.001** — Brute Force: Password Guessing

## Detection that caught it
```spl
index=main (EventCode=4625 OR EventCode=4624) Logon_Type=10
| stats count(eval(EventCode=4625)) AS fails count(eval(EventCode=4624)) AS success BY src_ip
| where fails >= 10 AND success >= 1
```

## Impact
The attacker obtained valid credentials for `admin.sys` on the DC. Depending on that account's
rights, this could lead to full domain compromise.

## Response actions taken
1. Disabled the `admin.sys` account.
2. Blocked `192.168.50.30` at the host firewall.
3. Reviewed the attacker's session for follow-on activity (new accounts, group changes).

## Recommendations
- Enforce an **account lockout policy** (e.g. 5 attempts / 15-minute lockout).
- **Remove RDP exposure** from the Domain Controller; use a jump host / VPN + MFA.
- Require **MFA** for remote access.
- Alert on 4625 → 4624 from one source as a standing detection (now deployed).
