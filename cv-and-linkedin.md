# CV bullets & LinkedIn post

## CV — projects section

**SOC Homelab — Active Directory Intrusion Detection with Splunk** · *personal lab*
- Built an isolated 3-VM lab (Windows Server 2022 AD, Splunk Enterprise on Ubuntu, Kali) on a
  segmented host-only network with static addressing for DNS/AD stability.
- Shipped Windows security telemetry to Splunk via Universal Forwarder; filtered at source with
  a `WinEventLog` whitelist to control licence and noise.
- Simulated brute-force (and spraying / Kerberoasting) attacks from Kali and wrote SPL detections
  with time-window thresholds, saved as Splunk alerts.
- Mapped each detection to MITRE ATT&CK and documented analyst incident reports (timeline, IOCs,
  response, recommendations).
- Applied least privilege (non-root Splunk service) and network segmentation throughout.

> Keep it to the strongest 3–4 lines on the CV itself; link to the GitHub repo.

## LinkedIn post (English)

> 🛡️ I built a SOC homelab to turn Security+ theory into hands-on detection skills.
>
> 3 isolated VMs: a Windows Server Active Directory domain, Splunk as the SIEM, and Kali as the
> attacker. I forward Windows security logs to Splunk, run real attacks from Kali, and write a
> detection + incident report for each one — mapped to MITRE ATT&CK.
>
> First detection: an RDP brute force (T1110.001). The interesting part isn't spotting the failed
> logons — it's catching the *successful* one that follows from the same IP, which is the
> difference between noise and a compromise.
>
> Full write-up, SPL queries and incident report on GitHub 👇 [link]
>
> Studying for CompTIA Security+ and open to junior SOC / cybersecurity roles.
> #SOC #Splunk #BlueTeam #CyberSecurity #MITREATTACK

## LinkedIn post (French)

> 🛡️ J'ai monté un homelab SOC pour transformer la théorie de Security+ en compétences concrètes
> de détection.
>
> 3 machines virtuelles isolées : un domaine Active Directory sous Windows Server, Splunk comme
> SIEM, et Kali comme attaquant. Je transfère les journaux de sécurité Windows vers Splunk, je
> lance de vraies attaques depuis Kali, et j'écris une détection + un rapport d'incident pour
> chacune, le tout mappé à MITRE ATT&CK.
>
> Première détection : un brute force RDP (T1110.001). Le plus intéressant n'est pas de repérer
> les échecs de connexion, mais la connexion *réussie* qui suit depuis la même IP — c'est ce qui
> distingue le bruit d'une véritable compromission.
>
> Write-up complet, requêtes SPL et rapport d'incident sur GitHub 👇 [lien]
>
> En préparation du CompTIA Security+, ouvert aux postes junior SOC / cybersécurité.
> #SOC #Splunk #BlueTeam #Cybersécurité
