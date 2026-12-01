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

Before looking for a particular login, I ran a short search to see which machines and log types had sent anything recently.

```spl
index=main earliest=-15m
| stats count by host, sourcetype
```

Seeing the domain controller here gave me a starting point. A working connection to the Splunk web page only told me I could reach Ubuntu from my browser. Finding fresh Windows Security events meant I could follow a login all the way from the DC to the index.

## Reading a failed login

My first attempt over RDP failed to connect. I switched to SMB. In the Windows Security log I could see the Kali IP and logon type 3, which Windows uses for network logons. Event 4625 showed the rejected login. The substatus was `0xC000006A`, meaning the password was wrong.

![Windows event 4625 with the target account, network logon type and failure substatus](screenshots/06-raw-4625.png)

The DC appears as the computer that recorded the event. The field I needed to identify the client was `Source_Network_Address`. It pointed back to `192.168.50.30`, the address I had assigned to Kali. That distinction mattered when I started grouping attempts by IP.

## Why the numbers looked wrong

At first I saw more failures than I expected. When I grouped the results by source, I found both `WinEventLog:Security` and the path to `Security.evtx`. I had configured the forwarder to monitor the raw file as well as collect the Security channel. I removed the extra file input, restarted the forwarder and checked fresh events.

![Splunk counts grouped by source, showing the Security channel and the raw event log path](screenshots/tshoot-04-duplicate-source.png)

I used a fresh login for that check because removing an input leaves previously indexed events in place. Looking at the whole hour would have mixed the old collection setup with the new one.

## Accounting for the successful logon

The success count needed a closer look too. One 4624 from Kali had `ANONYMOUS LOGON` in the account field. I excluded those entries and checked the named account in the remaining events. For the test window, my search counted two failures and one success from Kali.

![Splunk results for the test window](screenshots/07-detection-result.png)

I set the threshold low enough to catch my short test. The result groups events by source IP, so it answers a narrow question: did this client produce both failures and successes during the selected period? To establish their order, I would open the individual events, sort them by time, and compare the target accounts. A mistyped password followed by a normal login could produce the same counts.

## Checking the scheduled search

I saved the search to run every five minutes. When I couldn't find a notification, I checked Splunk's scheduler log. Two runs returned one matching row each. At 20:00 and 20:15 the search returned a row. At 20:20 it completed again with zero results. Seeing that last run helped me distinguish an empty result from a search that never ran.

![Splunk scheduler history with run status and result count](screenshots/09-scheduler-proof.png)

[Detection query and its limits](detections/01-smb-logons.md) · [Incident notes](reports/incident-001.md) · [Editable network diagram](screenshots/00-architecture.drawio)
