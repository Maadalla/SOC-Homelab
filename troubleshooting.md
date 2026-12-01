# Troubleshooting log

Real problems I hit and how I diagnosed them. Interviewers value this more than a clean
"everything worked" story — it shows how you actually think when something breaks.

---

## 1. Winsock error 10061 — forwarder couldn't reach Splunk

**Symptom:** The Universal Forwarder on the DC logged `connection refused` (Windows socket
error **10061**); no Windows events were arriving in Splunk.

**How I reasoned about it:** 10061 = "connection refused" = the packet reached the destination
but **nothing accepted it on that port**. That's different from a timeout (nothing there at all)
or "host unreachable" (routing). So the network path was fine; the problem was at port 9997
on the Splunk side. Two things have to be true for 9997 to answer:

1. Splunk is configured to **receive** on it (Settings → Forwarding and receiving → Configure receiving → 9997).
2. The Ubuntu firewall allows it inbound.

**Fix:**
```bash
# on the Splunk VM
sudo ufw allow 9997/tcp
sudo ufw reload
# verify Splunk is actually listening
sudo ss -tlnp | grep 9997
```
After enabling receiving in the UI and opening the port, events flowed within seconds.

**Lesson:** read the exact error code. "Connection refused" told me where to look before I
touched anything — the service/port, not the cable.

---

## 2. `inputs.conf` monitor didn't persist

**Symptom:** A CLI command to add a monitor didn't survive, so the input wasn't collecting.

**Fix:** Edited `inputs.conf` directly with the proper Windows Event Log stanza:
```ini
[WinEventLog://Security]
disabled = 0
index = main
whitelist = 4624,4625,4740,4769,4720,4728,4732,4756
```
then restarted the forwarder.

**Lesson:** Splunk is configured by `.conf` files in a known precedence order; the CLI and UI
are just ways to edit them. Knowing the file is the source of truth let me fix it directly.

---

## 3. (template) Field names didn't match my query

**Symptom:** `TargetUserName` / `src_ip` returned nothing.

**Why:** Those names come from the Splunk Add-on for Microsoft Windows. Without it, the raw
fields are `Account_Name` and `Source_Network_Address`.

**Fix:** `index=main EventCode=4625 | head 1`, read the real field names, used those.
