
# SOC Analyst Notes 🛡️

Personal notes and hands-on references from my journey as a SOC L1 intern — built while actually triaging alerts, not just studying theory. Beginner-friendly, practical, and updated as I learn.

---

## 📂 Contents
1. [Fundamentals](#1-fundamentals)
2. [SIEM & Log Analysis](#2-siem--log-analysis)
3. [Alert Triage](#3-alert-triage)
4. [Phishing & Email Analysis](#4-phishing--email-analysis)
5. [Malware & File Analysis](#5-malware--file-analysis)
6. [Threat Intelligence](#6-threat-intelligence)
7. [Incident Response](#7-incident-response)
8. [Tools Cheat Sheet](#8-tools-cheat-sheet)

---

## 1. Fundamentals

### Networking basics for SOC
- **OSI Model (what actually matters day to day):**
  - Layer 3 (Network) — IP addresses, routing. Most alerts reference source/destination IP here.
  - Layer 4 (Transport) — TCP/UDP, ports. Tells you *what kind* of traffic (port 443 = HTTPS, 3389 = RDP, 445 = SMB).
  - Layer 7 (Application) — HTTP, DNS, SMTP. Most phishing and web attack analysis happens here.
- **Common ports to know cold:**
  | Port | Service | Why it matters |
  |---|---|---|
  | 22 | SSH | Remote admin access — watch for brute force |
  | 23 | Telnet | Unencrypted, rarely legit today — flag it |
  | 25 | SMTP | Email — phishing/spam origin point |
  | 53 | DNS | C2 beaconing often hides in DNS queries |
  | 80/443 | HTTP/HTTPS | Web traffic, most common attack surface |
  | 445 | SMB | Lateral movement, ransomware spread |
  | 3389 | RDP | Remote access — common brute force target |

### Windows & Linux log basics
- **Windows Event Logs** (Event Viewer / Sysmon):
  - Event ID 4624 — successful logon
  - Event ID 4625 — failed logon (brute force indicator)
  - Event ID 4688 — new process created
  - Event ID 4720 — new user account created
  - Sysmon Event ID 1 — process creation (more detail than native Windows logs)
  - Sysmon Event ID 3 — network connection
- **Linux logs to check:**
  - `/var/log/auth.log` or `/var/log/secure` — authentication attempts
  - `/var/log/syslog` — general system activity
  - `last` and `lastb` commands — successful/failed login history

### Common attack types (the basics)
- **Phishing** — tricking a user into clicking/opening/entering credentials
- **Malware** — malicious software (ransomware, trojans, worms)
- **Brute force** — repeated login attempts to guess credentials
- **Lateral movement** — attacker moving from one compromised host to others
- **Privilege escalation** — attacker gaining higher permissions than they started with
- **C2 (Command & Control)** — compromised host "calling home" to attacker infrastructure

---

## 2. SIEM & Log Analysis

### Reading raw logs
- Don't panic at volume — focus on **timestamp, source IP, destination IP, user, action**. Everything else is context.
- Always ask: *is this the first time I'm seeing this behavior from this user/host?*

### Building queries (general logic, works across SIEMs)
```
index=security sourcetype=auth action=failure
| stats count by user, src_ip
| where count > 5
```
This pattern (count failed logins grouped by user/IP) is the backbone of brute-force detection — the syntax changes between Splunk/Sentinel/Wazuh but the logic stays the same.

- **Splunk:** uses SPL (`index=`, `| stats`, `| where`)
- **Microsoft Sentinel:** uses KQL (`SecurityEvent | where EventID == 4625 | summarize count() by Account`)
- **Wazuh:** rule-based, XML rule definitions, often paired with OpenSearch queries

### Spotting anomalies
- Baseline first — know what "normal" traffic/logins/process activity looks like for that user or host.
- Red flags:
  - Login at 3 AM from a user who only ever logs in 9–5
  - A process spawning from an unusual parent (e.g., `winword.exe` spawning `powershell.exe`)
  - A spike in outbound traffic to an IP/domain never seen before
  - Same user logging in from two geographically distant locations within minutes ("impossible travel")

---

## 3. Alert Triage

### My triage checklist
1. **What triggered the alert?** Read the raw alert, not just the summary.
2. **Who/what is involved?** User, host, IP, process.
3. **Is this expected behavior?** Check against baseline, scheduled tasks, known admin activity.
4. **Pivot the data.** Look at logs before and after the alert — what happened right before, and what happened right after?
5. **Check external context.** Run the IP/hash/domain through VirusTotal, AbuseIPDB, etc.
6. **Decide: benign, false positive, or true positive.**
7. **Document your reasoning** — even if it's benign, write *why*.

### False positive vs true positive
- **False positive** — alert fired, but the activity is legitimate (e.g., an admin running a script that looks like lateral movement).
- **True positive** — alert fired and the activity is actually malicious or policy-violating.
- **Benign true positive** — the activity really happened as flagged but isn't harmful (e.g., a pentest scan that was pre-approved).

### Escalation criteria (when to pass to L2/L3)
- Confirmed malicious activity beyond basic containment
- Evidence of lateral movement or privilege escalation
- Anything involving execs, finance, or critical infrastructure assets
- Alerts you've investigated for 15–20 minutes and still can't explain
- Anything matching a known active campaign/IOC list

---

## 4. Phishing & Email Analysis

### Reading email headers
- Use MXToolbox's header analyzer or manually check:
  - **Return-Path vs From** — mismatch is suspicious
  - **SPF/DKIM/DMARC results** — look for "fail" or "softfail"
  - **Received chain** — trace the hops; a weird originating IP/country is a flag
  - **Reply-To** — if different from From, that's a common phishing trick

### Sandboxing suspicious attachments
- Never open attachments on your host machine — always sandbox first.
- **Any.Run** — good for watching behavior live (process tree, network calls, registry changes)
- **Joe Sandbox** — detailed automated behavior report
- Look for: dropped files, outbound connections, registry persistence, spawned processes

### Red flags checklist
- Urgency language ("your account will be suspended")
- Mismatched or lookalike domains (`paypa1.com` instead of `paypal.com`)
- Unexpected attachments, especially `.zip`, `.exe`, `.html`, or macro-enabled Office files
- Generic greeting ("Dear Customer") on an email claiming to be from someone specific
- Link text doesn't match the actual URL (hover before clicking)

---

## 5. Malware & File Analysis

### VirusTotal / Hybrid Analysis workflow
1. Get the file hash (MD5/SHA256) — never upload sensitive/internal files directly if hash lookup is enough.
2. Search the hash on VirusTotal first — if it's known, you get instant verdicts from 70+ engines.
3. If unknown, consider detonating in a sandbox (Any.Run / Hybrid Analysis) instead of uploading blindly, especially for sensitive files.
4. Check the "Relations" and "Behavior" tabs on VirusTotal for dropped files, contacted IPs, and mutexes.

### Static vs dynamic analysis
- **Static** — examining the file without running it (strings, hashes, metadata, PE headers). Safer, faster, less complete.
- **Dynamic** — actually running the file in a sandbox to observe real behavior. Slower, riskier if not isolated, but far more revealing.

### Hash, URL, and IP reputation checks
- Always cross-check at least **two sources** before concluding malicious/benign.
- A single "clean" result doesn't mean safe — some malware is new enough to not yet be flagged.

---

## 6. Threat Intelligence

### How I use each tool
- **AbuseIPDB** — quick check: "has this IP been reported for abuse before, and how recently?"
- **AlienVault OTX** — community-submitted threat intel; good for context on broader campaigns an IOC might belong to.
- **Talos Intelligence** — reputation lookups for IPs, domains, and email senders; especially useful for spam/phishing source checks.
- **Shodan** — see what services/ports an IP has exposed to the internet; useful when investigating external infrastructure.

### Mapping IOCs to MITRE ATT&CK
- Every alert should ideally map to a **Tactic → Technique**.
- Example: a suspicious PowerShell command with encoded arguments →
  - Tactic: Execution
  - Technique: T1059.001 (PowerShell)
- Doing this consistently builds pattern recognition over time — you start seeing the "technique" behind the alert, not just the alert itself.

---

## 7. Incident Response

### IR Lifecycle
1. **Preparation** — tooling, playbooks, access in place before an incident happens
2. **Detection & Analysis** — alert fires, you investigate and confirm
3. **Containment** — isolate affected host/account to stop spread
4. **Eradication** — remove the malicious artifact/access
5. **Recovery** — restore systems to normal operation
6. **Lessons Learned** — post-incident review, update detections/playbooks

### Sample incident write-up template
```
Title:
Date/Time Detected:
Analyst:
Severity:

Summary:
(1-2 sentences: what happened)

Timeline:
- HH:MM — alert triggered
- HH:MM — investigation started
- HH:MM — containment action taken
- HH:MM — resolved

Indicators:
- IP(s):
- Hash(es):
- Domain(s):

Root Cause:

Actions Taken:

Recommendations:
```

### Documentation habits that saved me time
- Write the ticket as if someone else has to pick it up cold — because eventually they will.
- Note what you *ruled out*, not just what you found — saves the next analyst from repeating your steps.
- Timestamp everything. "Earlier today" means nothing in a log review six months later.

---

## 8. Tools Cheat Sheet

| Tool | One-line use |
|---|---|
| **Any.Run** | Watch a suspicious file/link execute live in a sandbox |
| **Joe Sandbox** | Automated detailed malware behavior report |
| **VirusTotal** | Check reputation of a file hash, URL, or domain |
| **URLScan.io** | See exactly what a link loads, with screenshots |
| **Talos Intelligence** | IP/domain/email reputation lookup |
| **AbuseIPDB** | Check if an IP has been reported for abuse |
| **AlienVault OTX** | Community threat intel and campaign context |
| **Shodan** | See what services/ports an IP exposes |
| **MXToolbox** | Analyze email headers, SPF/DKIM/DMARC |
| **CyberChef** | Decode base64, decrypt, convert data formats fast |
| **MITRE ATT&CK** | Map observed activity to attacker tactics/techniques |

### CyberChef recipes I use often
- **Base64 Decode** → quick decode of encoded PowerShell commands
- **From Hex → Render** → decoding hex-encoded payloads
- **Magic** wand → when you don't know the encoding, let CyberChef guess

---

## 🎯 Why This Repo
Built this to:
- Reinforce what I learn on the job
- Have a reference I can revisit instead of re-searching the same thing twice
- Share with other interns starting out in SOC

---

## 🤝 Contributing
Open to suggestions, corrections, or additions — feel free to open a PR or issue.

---

## 📫 Connect
[LinkedIn](your-link-here)

---

*Last updated: November 2026*

