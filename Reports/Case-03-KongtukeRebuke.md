# Incident Report: Case 03 (Kongtuke Rebuke)

## 1. Executive Summary
On September 11, 2026, a Windows workstation (`DESKTOP-6T17ZFM`, IP `10.9.11.135`) logged in under domain user `gmcdowell` was compromised through a ClickFix / LandUpdate808 infection chain. After visiting a compromised website (`quadcinema[.]com`) at `20:05:55Z`, the browser silently connected over QUIC to a fake-CAPTCHA redirect (`aatthews[.]cfd`). Roughly 37 seconds later, the host contacted staging domains (`winrun2915[.]com`, `logincrypt8338[.]com`, and `opscast3707[.]net`), downloaded the legitimate `36 MB` Node.js runtime from `nodejs[.]org` to execute malicious JavaScript, and established an HTTP C2 channel to `know[.]mom-nower[.]com` (`86[.]106[.]87[.]134`). Following initial C2 contact, the host performed Active Directory reconnaissance (`SAMR` and `DRSUAPI`) against the Domain Controller (`10.9.11.2`), exfiltrated a `4.45 MB` gzip-wrapped encrypted payload (`hfwniayzki`), and transitioned to rotating backup C2 domains.

## Evidence Metadata
* **Capture File:** `2026-09-11-traffic-analysis-exercise.pcap`
* **File Size:** `59 MB` (`58,303,914 bytes`)
* **SHA-256:** `21bb800849459709a7ceb5513573b2b20f090ffccd00eb89b9886feedd47a2df`
* **Total Packets:** `73,779`
* **Capture Duration:** `00:21:09` (`2026-09-11 20:05:55Z` to `20:27:05Z`)
---

## 2. Infected Host Profile

| Field | Value |
| :--- | :--- |
| **Internal IP** | `10.9.11.135` |
| **MAC Address** | `08:D4:0C:7A:29:1E` (Intel Corporate) |
| **Hostname** | `DESKTOP-6T17ZFM` (`DESKTOP-6T17ZFM.overhands.org`) |
| **AD Domain** | `OVERHANDS.ORG` |
| **Domain Controller** | `10.9.11.2` (`WIN-GTWXC9UYSE4.overhands.org`) |
| **Windows Username** | `gmcdowell` |
| **Operating System** | Windows 10 (`10.0`) |

![Infected Host and User Profile](../Images/Case-03/02_host_user_profile.png)
*Figure 1: Infected host profile (`10.9.11.135`, `DESKTOP-6T17ZFM`), Domain Controller (`10.9.11.2`), domain (`OVERHANDS.ORG`), and user (`gmcdowell`) in NetworkMiner.*

---

## 3. Attack Timeline (UTC)

| Timestamp (UTC)                      | Stage                 | Activity                                                                                                                                                          | Packet Reference                               |
| :----------------------------------- | :-------------------- | :---------------------------------------------------------------------------------------------------------------------------------------------------------------- | :--------------------------------------------- |
| `2026-09-11 20:05:55Z` - `20:05:56Z` | **Initial Access**    | User `gmcdowell` visits compromised site `quadcinema[.]com` (`104[.]196[.]13[.]170`), which triggers a QUIC redirect to `172[.]67[.]205[.]86` (`aatthews[.]cfd`). | Packets `9`, `53`                              |
| `2026-09-11 20:06:33Z` - `20:06:38Z` | **Payload Staging**   | Host connects to ClickFix / MintsLoader staging domains `winrun2915[.]com`, `logincrypt8338[.]com`, and `opscast3707[.]net` (`7 MB` TLS transfer).                | Packets `3217`, `3253`, `5173`, `5224`, `5289` |
| `2026-09-11 20:06:47Z`               | **Runtime Delivery**  | Host downloads the legitimate `36 MB` Node.js runtime from `nodejs[.]org` (`104[.]16[.]212[.]131`) in `3.8 seconds` to run malicious JavaScript locally.          | Packet `14305`                                 |
| `2026-09-11 20:06:57Z`               | **C2 Established**    | Ten seconds after Node.js downloads, `10.9.11.135` starts plain HTTP `GET`/`POST` C2 traffic to `know[.]mom-nower[.]com` (`86[.]106[.]87[.]134`).                 | Packets `62434`, `62493`                       |
| `2026-09-11 20:08:07Z` - `20:08:48Z` | **AD Reconnaissance** | Host executes `SAMR` group/domain enumeration and `DRSUAPI` discovery against Domain Controller `10.9.11.2` across 270 packets.                                   | Packets `62632`, `62745`, `62835`              |
| `2026-09-11 20:10:03Z`               | **Data Exfiltration** | Host uploads a `4,447 kB` gzip-wrapped encrypted payload (`hfwniayzki`) via HTTP `POST` to `know[.]mom-nower[.]com`, later rotating to backup C2 domains.         | Packets `69456`, `72559`+                      |

---

## 4. Investigation Findings

### Initial Triage
Wireshark's Protocol Hierarchy showed that 77.3% (`45.07 MB`) of traffic was encrypted TLS, alongside an unusual `5.49 MB` (9.4%) block of raw TCP `Data` across 485 packets. Reviewing unfiltered IPv4 Conversations sorted by total bytes isolated `10.9.11.135` as the sole active workstation and highlighted three top external conversations:
* **`104[.]16[.]212[.]131` (`nodejs[.]org`):** `36 MB` downloaded in `3.8 seconds` at `51.61s`.
* **`172[.]67[.]180[.]55` (`opscast3707[.]net`):** `7 MB` downloaded over `733 seconds` starting at `42.64s`.
* **`86[.]106[.]87[.]134` (`know[.]mom-nower[.]com`):** `5 MB` pushed **outbound** (`Bytes A -> B`) over `1,194 seconds` starting at `61.65s`, matching the `5.49 MB` TCP `Data` anomaly.

![IPv4 Conversations](../Images/Case-03/01_ipv4_conversations.png)
*Figure 2: Unfiltered IPv4 Conversations highlighting the `36 MB` Node.js download, `7 MB` staging transfer, and `5 MB` outbound upload to `86.106.87.134`.*

### Tracing Initial Access
Filtering outbound web traffic prior to Packet `5290` (`frame.number < 5290 and (tls.handshake.type == 1 or http.request)`) reconstructed the ClickFix / LandUpdate808 infection chain. At `20:05:55Z` (Packet `9`), `10.9.11.135` visited the compromised website `quadcinema[.]com` (`104[.]196[.]13[.]170`). One second later (Packet `53`), the browser connected over QUIC (UDP/443) to `172[.]67[.]205[.]86`, which NetworkMiner's DNS records linked to the fake-CAPTCHA domain `aatthews[.]cfd`. Thirty-seven seconds later at `20:06:33Z` (consistent with a user copying and pasting a ClickFix lure command into Windows Run), the host reached out to `winrun2915[.]com` (`104[.]21[.]91[.]138`), followed seconds later by `logincrypt8338[.]com` (`172[.]67[.]214[.]168`) and `opscast3707[.]net` (`172[.]67[.]180[.]55`).

![Initial Access Chain](../Images/Case-03/03_initial_access_chain.png)
*Figure 3: Initial access chain from `quadcinema.com` and QUIC redirect (`172.67.205.86`) to staging domains `winrun2915.com`, `logincrypt8338.com`, and `opscast3707.net`.*

### Node.js Delivery and HTTP C2 Channel
Nine seconds after contacting `opscast3707[.]net`, `10.9.11.135` connected to `nodejs[.]org` (`104[.]16[.]212[.]131`) at `20:06:47Z` (Packet `14305`) and downloaded the `36 MB` Node.js runtime. Attackers in ClickFix campaigns abuse official Node.js binaries to execute malicious JavaScript locally while blending in with legitimate developer tools. Ten seconds later at `20:06:57Z` (Packets `62434` and `62493`), the host began sending alternating plain HTTP `GET` and `POST` C2 requests to `know[.]mom-nower[.]com` (`86[.]106[.]87[.]134`) with a 64-character hex identifier in the URI (`4a0fd955...bc16e9`), while `opscast3707[.]net` maintained periodic TLS check-ins roughly every 48 seconds.

![Node.js Delivery and C2 Traffic](../Images/Case-03/04_nodejs_and_c2_traffic.png)
*Figure 4: Handoff from `opscast3707.net` and `nodejs.org` into HTTP C2 traffic on `86.106.87.134`, including the `POST` upload of `hfwniayzki` at Packet `69456`.*

### Data Exfiltration and Rotating C2 Domains
At `20:10:03Z` (Packet `69456`), the URI hex identifier rotated to `99099296...ca1ab` and `10.9.11.135` sent an outbound HTTP `POST` uploading `4,447 kB` (`hfwniayzki`, `application/octet-stream`) to `know[.]mom-nower[.]com`. Exporting `hfwniayzki` via `File -> Export Objects -> HTTP` and inspecting it in Kali showed `gzip compressed data, from TOPS/20` (original size `4,445,652 bytes`). Decompressing the file with `gunzip` produced raw high-entropy `data` with no recognizable file header and zero VirusTotal hits, consistent with victim-specific encrypted exfiltration. Starting at Packet `72559`, C2 traffic shifted into a repeating `75 bytes` / `26 kB` `application/octet-stream` pattern across rotating subdomains of `comonto-rsr[.]com`, `fif-lost[.]com`, `bert-hits[.]com`, and `mom-nower[.]com`.

![HTTP Export Objects](../Images/Case-03/05_http_export_exfil.png)
*Figure 5: Wireshark HTTP Export Objects showing the `4,447 kB` `hfwniayzki` upload and the rotating `75 bytes` / `26 kB` C2 domain cluster.*

### Post-Infection Scoping
Because Protocol Hierarchy flagged `SAMR` (200 packets) and `Active Directory Replication` (70 packets), internal traffic between `10.9.11.135` and the Domain Controller (`10.9.11.2`) was filtered using `samr or drsuapi`. Starting at `20:08:07Z` (70 seconds after C2 began), `10.9.11.135` issued automated `SAMR` calls (`EnumDomains`, `LookupNames`, `OpenGroup`, `QueryGroupInfo`, `QueryGroupMember`, `LookupRids`) followed by `DRSUAPI` calls (`DsBind`, `DsGetDomainControllerInfo`, `DsCrackNames`) at `20:08:28Z` and `20:08:48Z`. This confirms post-infection Active Directory reconnaissance against `OVERHANDS.ORG`, though no lateral movement to other workstations was observed during the capture window.

---

## 5. Indicators of Compromise (IOCs)

### High-Confidence Network IOCs
| Type                    | Indicator (Defanged)                                                                                                                                                                                                  | Role                                                              |
| :---------------------- | :-------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | :---------------------------------------------------------------- |
| **Domain / IPv4**       | `aatthews[.]cfd` (`172[.]67[.]205[.]86`)                                                                                                                                                                              | ClickFix / LandUpdate808 fake-CAPTCHA redirect (QUIC)             |
| **Domain / IPv4**       | `winrun2915[.]com` (`104[.]21[.]91[.]138`)                                                                                                                                                                            | Initial ClickFix command staging                                  |
| **Domain / IPv4**       | `logincrypt8338[.]com` (`172[.]67[.]214[.]168`)                                                                                                                                                                       | Secondary staging domain                                          |
| **Domain / IPv4**       | `opscast3707[.]net` (`172[.]67[.]180[.]55`)                                                                                                                                                                           | MintsLoader / payload staging and periodic TLS C2                 |
| **Domain / IPv4**       | `know[.]mom-nower[.]com` (`86[.]106[.]87[.]134`)                                                                                                                                                                      | Primary HTTP C2 and `4.45 MB` exfiltration target                 |
| **Rotating C2 Domains** | `now[.]comonto-rsr[.]com`, `firt[.]comonto-rsr[.]com`, `start[.]comonto-rsr[.]com`, `stream[.]fif-lost[.]com`, `hyko[.]fif-lost[.]com`, `second[.]bert-hits[.]com`, `gets[.]bert-hits[.]com`, `www[.]bert-hits[.]com` | Secondary rotating HTTP C2 domains (`75 bytes` / `26 kB` pattern) |

### Context / Benign Infrastructure (Do Not Block)
*Note: Several staging domains resolve to shared Cloudflare IPs (`104.21.x.x`, `172.67.x.x`). Block malicious staging infrastructure at the domain/DNS level rather than by IP to avoid collateral outages.*

| Type | Indicator (Defanged) | Observed Role |
| :--- | :--- | :--- |
| **Domain / IPv4** | `quadcinema[.]com` (`104[.]196[.]13[.]170`) | Compromised legitimate website used for initial redirection |
| **Domain / IPv4** | `nodejs[.]org` (`104[.]16[.]212[.]131`) | Legitimate Node.js download site abused to stage a local JS runtime |

---

## 6. Recommended Remediation Actions
1. **Isolate the Host:** Quarantine `DESKTOP-6T17ZFM` (`10.9.11.135`) from the `OVERHANDS.ORG` network via EDR or switch port isolation to stop ongoing C2 beaconing and potential lateral movement.
2. **Reset Credentials:** Force a password reset and revoke active Kerberos tickets and sessions for domain user `gmcdowell`, assuming credentials and local browser data were exfiltrated in the `4.45 MB` upload.
3. **Block IOCs at the Domain Level:** Block all malicious staging and C2 domains listed in Section 5 on DNS filters and web proxies, and block direct outbound traffic to `86[.]106[.]87[.]134`.
4. **Investigate Endpoint and AD Artifacts:** Inspect `DESKTOP-6T17ZFM` for unauthorized Node.js installations, RunMRU registry entries (`winrun2915[.]com`), and persistence mechanisms. Review Domain Controller (`10.9.11.2`) logs for any follow-up authentication anomalies stemming from the `SAMR` and `DRSUAPI` reconnaissance.
```[cite: 10, 11, 12, 13, 14, 15, 16]
