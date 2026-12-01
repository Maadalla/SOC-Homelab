# Screenshots index

## In the README (captured ✅)
| File | What it shows |
|---|---|
| `04-logs-flowing.png` | `stats count by host, sourcetype` — logs arriving from the DC |
| `05-nxc-attack.png` | NetExec SMB spray: failures + green `[+]` success ⚠️ blur `pass0809?` before publishing |
| `06-raw-4625.png` | Raw 4625 event: Account_Name, Logon_Type 3, Source_Network_Address, sub-status 0xC000006A |
| `07-detection-result.png` | Correlated detection: fails=2, success=1, admin.sys |
| `08-alert-config.png` | Scheduled alert, cron `*/5 * * * *` |
| `09-scheduler-proof.png` | `index=_internal sourcetype=scheduler` — runs with result_count=1 (fired) |

## Troubleshooting / evidence (captured ✅)
| File | What it shows |
|---|---|
| `tshoot-01-vmnet2-ping-fail.png` | "Destination Host Unreachable" — the VMnet2 Layer-2 issue |
| `tshoot-02-forwarder-wont-start.png` | Windows forwarder service failing to start |
| `tshoot-03-hydra-rdp-failed.png` | Hydra RDP `connection failed to establish` (why I switched to NetExec) |
| `tshoot-04-duplicate-source.png` | Duplicate `.evtx` source double-counting events |
| `tshoot-05-duplicate-fixed.png` | Single `WinEventLog:Security` source after the fix |
| `tshoot-06-btool-found-monitor.png` | `btool` locating the bad `[monitor://...]` stanza |
| `tshoot-07-inputs-conf-monitor.png` | The offending `inputs.conf` monitor stanza |
| `tshoot-08-btool-wineventlog-ok.png` | `btool` confirming the real `[WinEventLog://...]` inputs exist |
| `finding-anonymous-logon.png` | ANONYMOUS LOGON 4624 from Kali (null-session recon) |
| `4624-success-admin-sys.png` | The real 4624 success for admin.sys from the Kali IP |
| `detection-before-tuning.png` | The noisy detection before filtering ANONYMOUS LOGON |

## Newly captured ✅
| File | What it shows |
|---|---|
| `00-architecture.png` | Lab data-flow diagram (editable source: `00-architecture.drawio`) |
| `02-ad-users.png` | AD Administrative Center: OU `Employes` with Admin System (`admin.sys`) + Stagiaire Dev |
| `03-splunk-receiving-9997.png` | Splunk Receive data: port 9997 Enabled |

## Alert firing — covered by `09-scheduler-proof.png`
The scheduler log (result_count=1) is the proof the alert fired. The "Add to Triggered Alerts"
action writes only to the Triggered Alerts list and pushes no bell notification, so no separate
`10-triggered-alert.png` is needed.

## Still to capture ⬜
Nothing — all screenshots are captured. ✅

Captured since: `00-architecture.png` + `00-architecture.drawio` (editable lab diagram).
