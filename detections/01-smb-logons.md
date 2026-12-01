# Failed and successful SMB logons from Kali

I used this search against the events from my lab test. I selected the test window in Splunk's time picker.

```spl
index=main (EventCode=4625 OR EventCode=4624) Source_Network_Address="192.168.50.30" Logon_Type=3 NOT "ANONYMOUS LOGON"
| stats count(eval(EventCode=4625)) AS fails
        count(eval(EventCode=4624)) AS success
        values(Account_Name) AS accounts BY Source_Network_Address
| where fails>=2 AND success>=1
```

I chose two failures as the threshold because this was a short test. The source IP filter limits the search to my Kali VM. The saved alert runs every five minutes and looks for at least one result.

The search counts events over the selected window. An ordinary user retrying a mistyped password could produce the same counts. Two users sharing a source IP could also appear in one row. To investigate a match, I open the events, sort by time and compare the target account in each failed and successful logon.

[Result from my test](../screenshots/07-detection-result.png) · [Saved alert settings](../screenshots/08-alert-config.png)
