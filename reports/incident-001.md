# Incident 001 | SMB authentication test

I investigated network logons from my Kali VM (`192.168.50.30`) to my Windows domain controller (`192.168.50.10`). I generated the activity using the lab account `admin.sys`.

| Observation | Evidence |
| --- | --- |
| Windows recorded a failed network logon with a wrong-password substatus. | [Event 4625](../screenshots/06-raw-4625.png) |
| Windows also recorded a successful logon for the named account. | [Event 4624](../screenshots/4624-success-admin-sys.png) |
| An anonymous logon from the same IP showed up during investigation. | [Anonymous account event](../screenshots/finding-anonymous-logon.png) |
| After excluding anonymous activity, Splunk counted two failures and one success from Kali in the selected window. | [Search result](../screenshots/07-detection-result.png) |

**Disposition.** Expected lab activity. I knew who controlled the client and the account. In a live investigation I would verify who used the source machine and check the target account and timestamps on each event before escalating.

**Alert check.** The scheduler recorded one matching row at 20:00 and another at 20:15. The 20:20 run returned zero. I verified those search results. Delivery of a notification was unconfirmed. [Scheduler log](../screenshots/09-scheduler-proof.png)
