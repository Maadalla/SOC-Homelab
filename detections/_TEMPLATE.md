# Detection NN — <attack name>

| | |
|---|---|
| **MITRE ATT&CK** | [TXXXX — name](https://attack.mitre.org/techniques/TXXXX/) |
| **Attacker** | Kali 192.168.50.30 |
| **Target** | <host / service> |
| **Key events** | <Event IDs> |
| **Severity** | <Low / Medium / High> + one line why |

## 1. What the attack is, and why it works
<Plain-language explanation. What is the attacker trying to achieve, and what weakness lets them?>

## 2. How I ran it
```bash
<the exact command from Kali>
```
> 📸 screenshot of the attack running

## 3. What it created in the logs
<Which events appeared, and the fields that identify the attack.>
> 📸 screenshot of one raw event in Splunk

## 4. The detection (SPL), and why it works
```spl
<your search>
```
<Explain each line: what it filters, groups, and the threshold.>

## 5. Make it a real alert
<Schedule + trigger condition.>
> 📸 screenshot of the saved alert

## 6. False positives & tuning
| False positive | Why | How I'd tune |
|---|---|---|
| | | |

## 7. Response — what an L1 analyst does next
1. Confirm
2. Contain
3. Investigate
4. Recommend
5. Report
