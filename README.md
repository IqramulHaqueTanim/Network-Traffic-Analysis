# Network Traffic Analysis

A collection of hands-on network traffic analysis and incident response investigations based on real-world malware PCAP captures from Malware-Traffic-Analysis.net. Each case documents the full SOC triage workflow: identifying compromised hosts and users, reconstructing initial access and C2 timelines, extracting and verifying payloads, scoping post-infection activity, and producing actionable Indicators of Compromise (IOCs) and remediation steps.

---

## Investigated Cases

| Case | Environment | Malware / Threat Pattern | Key Findings | Report |
| :--- | :--- | :--- | :--- | :--- |
| **Case 01** | `NATUREFORCE.COM` | Trojan / Backdoor (`runner_ilove.exe`) | Host `10.10.1.128` (`bdiaz`) visited `holtandberyl[.]com`, downloaded a 1.57 MB executable via `curl/8.21.0` over TCP port `9000` (41/60 VT detections), and established a non-standard encrypted C2 channel to `195[.]63[.]128[.]106:443`. | [Case 01 Report](Reports/Case-01-Natureforce.md) |
| **Case 02** | `FIRSTTOLAST.TECH` | FormBook / XLoader Infostealer | Host `172.16.8.49` (`rvance`) sent 113 unencrypted HTTP `POST` requests (`4.53 MB`) across 15 external IPs using a hardcoded `Firefox/39.0` User-Agent and `2kn1=` form parameter to blend C2 traffic with decoy `404` sites. Scoped and cleared a second internal host (`172.16.8.53`). | [Case 02 Report](Reports/Case-02-FirstToLast.md) |
| **Case 03** | `OVERHANDS.ORG` | ClickFix / LandUpdate808 + Node.js Execution | Host `10.9.11.135` (`gmcdowell`) hit a fake-CAPTCHA redirect (`quadcinema[.]com` -> `aatthews[.]cfd` over QUIC), staged payloads via `winrun2915[.]com` and `opscast3707[.]net`, downloaded legitimate Node.js (`36 MB`), ran `SAMR`/`DRSUAPI` AD recon against `10.9.11.2`, and exfiltrated a `4.45 MB` gzip-wrapped encrypted payload (`hfwniayzki`). | [Case 03 Report](Reports/Case-03-KongtukeRebuke.md) |

---

## Methodology & Workflow

Every investigation follows a consistent, repeatable SOC triage process:
1. **Traffic Triage:** Review Wireshark Protocol Hierarchy and unfiltered IPv4/TCP Conversations to spot abnormal data volumes, outbound upload spikes, and non-standard ports.
2. **Host & User Profiling:** Use NetworkMiner, Kerberos, and DNS/SMB traffic to map internal IPs, MAC addresses, hostnames, AD domains, Domain Controllers, and affected user accounts.
3. **Timeline Reconstruction:** Filter HTTP requests, TLS Client Hello (SNI), and QUIC handshakes to trace initial access, payload staging, and C2 handoffs in UTC.
4. **Payload & Exfiltration Analysis:** Export HTTP objects, verify file types and hashes via Linux CLI (`file`, `gunzip`, `sha256sum`), and cross-check observables on VirusTotal.
5. **Post-Infection Scoping:** Check for secondary C2 channels, internal lateral movement, and Active Directory reconnaissance (`SMB2`, `LDAP`, `SAMR`, `DRSUAPI`), while ruling out benign background traffic.
6. **Reporting & Remediation:** Separate high-confidence actionable IOCs from decoy or shared CDN infrastructure and provide prioritized containment steps.

---

## Tools Used
* **Packet Analysis:** Wireshark
* **Host Profiling & Artifact Extraction:** NetworkMiner v3.2
* **Payload Inspection:** Kali Linux CLI
* **Threat Intelligence:** VirusTotal

---

## Repository Structure

```text
Network-Traffic-Analysis/
├── Images/
│   ├── Case-01/
│   ├── Case-02/
│   └── Case-03/
├── PCAPs/
│   └── README.md
├── Reports/
│   ├── Case-01-Natureforce.md
│   ├── Case-02-FirstToLast.md
│   └── Case-03-KongtukeRebuke.md
├── LICENSE
└── README.md
```

---

## Disclaimer & License
All PCAP exercises are sourced from [Malware-Traffic-Analysis.net](https://www.malware-traffic-analysis.net/) for educational and defensive security analysis. All malicious domains, URLs, and IP addresses in these reports are defanged (`[.]`, `hxxp`) to prevent accidental clicks.

This repository is licensed under the [MIT License](LICENSE).
