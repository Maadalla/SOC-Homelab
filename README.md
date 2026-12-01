# Active Directory logons in Splunk

I built this lab to see what Windows records when someone signs in over the network. I used a test account called `admin.sys`, made several login attempts from Kali, then looked for them in Splunk. The part that took the most time was figuring out why my counts were off.

## Setup

![Three VMs on the VMware host-only network](screenshots/00-architecture.png)

All three VMs used static addresses on VMnet2 (`192.168.50.0/24`).

| Machine | Address | What I used it for |
| --- | --- | --- |
| Windows Server 2022 | 192.168.50.10 | Domain controller and DNS for `corp.maadalla.local`. The Splunk Universal Forwarder collected the Windows Security log. |
| Ubuntu | 192.168.50.20 | Ran Splunk Enterprise and received forwarded events on TCP 9997. |
| Kali Linux | 192.168.50.30 | Client for the SMB login test. |

I set the Windows forwarder to send events to the Ubuntu VM, then checked that I could find the domain controller in Splunk's `main` index. [Forwarder settings](screenshots/01-forwarder-outputs.png) · [Receiving port](screenshots/03-splunk-receiving-9997.png) · [First events in Splunk](screenshots/04-logs-flowing.png)

## Why I changed the search

My first attempt over RDP failed to connect. I switched to SMB. In the Windows Security log I could see the Kali IP and logon type 3, which Windows uses for network logons. Event 4625 showed the rejected login. The substatus was `0xC000006A`, meaning the password was wrong. [Failed logon event](screenshots/06-raw-4625.png)

At first I saw more failures than I expected. When I grouped the results by source, I found both `WinEventLog:Security` and the path to `Security.evtx`. I had configured the forwarder to monitor the raw file as well as collect the Security channel. I removed the extra file input, restarted the forwarder and checked fresh events. [Sources before the fix](screenshots/tshoot-04-duplicate-source.png) · [Events after the fix](screenshots/tshoot-05-duplicate-fixed.png)

The success count needed a closer look too. One 4624 from Kali had `ANONYMOUS LOGON` in the account field. I excluded those entries and checked the named account in the remaining events. For the test window, my search counted two failures and one success from Kali.

![Splunk results for the test window](screenshots/07-detection-result.png)

I saved the search to run every five minutes. When I couldn't find a notification, I checked Splunk's scheduler log. Two runs returned one matching row each. That's what I could verify from the log. [Scheduler results](screenshots/09-scheduler-proof.png)

[Detection query and its limits](detections/01-smb-logons.md) · [Incident notes](reports/incident-001.md) · [Editable network diagram](screenshots/00-architecture.drawio)
