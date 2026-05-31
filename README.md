# 🔍 SOC L1/L2 Web Attack Investigation Guide

---

## 📋 Table of Contents
1. [The SOC Mindset](#the-soc-mindset)
2. [Key Terminology](#key-terminology)
3. [Attack Story — Simple Overview](#attack-story--simple-overview)
4. [Investigation Phases](#investigation-phases)
5. [SPL Query Cheat Sheet](#spl-query-cheat-sheet)
6. [Log Sources Reference](#log-sources-reference)
7. [HTTP Status Codes](#http-status-codes)
8. [Red Flags Cheat Sheet](#red-flags-cheat-sheet)
9. [IOC Tracking Template](#ioc-tracking-template)
10. [Incident Report Template](#incident-report-template)
11. [External Tools](#external-tools)
12. [SOC Career Path](#soc-career-path)
13. [Golden Rules](#golden-rules)

---

## The SOC Mindset

Think of every investigation like a **crime scene**:

```
The Victim    = The targeted website/system
The Crime     = The attack (defacement, breach, etc.)
The Criminal  = The attacker (IP, group)
Your Role     = Detective (SOC Analyst)
Your Tool     = Splunk (to find evidence)
```

### Every Investigation Answers 5 Questions:
| Question | What You're Looking For |
|----------|------------------------|
| **WHO?** | Attacker IP, threat group |
| **WHAT?** | Type of attack, files involved |
| **WHEN?** | Timeline of events |
| **HOW?** | Attack method, tools used |
| **WHERE?** | Affected systems, spread |

---

## Key Terminology

| Term | Meaning |
|------|---------|
| `src_ip` / `c_ip` | Source IP — who **sent** the traffic (client) |
| `dest_ip` / `s_ip` | Destination IP — who **received** the traffic (server) |
| `http_method` | GET = reading, POST = sending/uploading data |
| `uri` / `url` | The web path being accessed |
| `form_data` | Data submitted via web form (e.g. login credentials) |
| `status` | HTTP response code (200=OK, 403=Forbidden, etc.) |
| `user_agent` | Browser/tool identifier making the request |
| `IOC` | Indicator of Compromise — evidence of an attack |
| `SIEM` | Security Information and Event Management (e.g. Splunk) |
| `IDS` | Intrusion Detection System (e.g. Suricata) |
| `CMS` | Content Management System (e.g. Joomla, WordPress) |

### Important Insight — Role Reversal:
```
Normal Traffic:
  Internet User → Web Server (server is DESTINATION)

After Compromise:
  Web Server → Attacker Server (server is now SOURCE!)

⚠️  When your web server starts making OUTBOUND
    connections = RED FLAG = It may be compromised!
```

---

## Attack Story — Simple Overview

A typical web defacement attack follows this pattern:

```
CHAPTER 1 — Reconnaissance
  Attacker scans the website using tools like Acunetix/Nmap
  "Let me find weaknesses..."

CHAPTER 2 — Brute Force
  Attacker tries thousands of passwords on the admin login
  "Let me guess the password..."

CHAPTER 3 — Initial Access
  Attacker gains admin access to the CMS (e.g. Joomla)
  "I'm in!"

CHAPTER 4 — Upload Malware
  Attacker uploads a malicious executable (.exe, .php, etc.)
  "Now let me take control..."

CHAPTER 5 — Defacement / Impact
  Web server is forced to download the defacement file
  "Website is now defaced!"
```

---

## Investigation Phases

### Phase 1 — Getting Started
```
STEP 1: Read the alert carefully
        → What triggered it?
        → What is the target?
        → When did it happen?

STEP 2: Open Splunk
        → Set time range to "All Time" first
        → Start BROAD then NARROW

STEP 3: Identify what log sources have data
```
```splunk
index=* "target-website.com"
| stats count by sourcetype
| sort -count
```

---

### Phase 2 — Find the Web Server IP
```splunk
index=* "target-website.com" sourcetype=stream:http
| stats count by dest_ip
| sort -count
```
> Most traffic going TO an IP = That IP is the web server

**Common Ports:**
| Port | Service |
|------|---------|
| 80 | HTTP web server |
| 443 | HTTPS web server |
| 22 | SSH |
| 3389 | RDP |
| 8080 | Alternative HTTP |

---

### Phase 3 — Find the Attacker IP
```splunk
index=* dest_ip="WEBSERVER_IP"
| stats count by src_ip
| sort -count
```
> High request count from one IP = Suspicious!

---

### Phase 4 — Identify Attack Type

#### 4A — Detect Scanning Activity
```splunk
index=* src_ip="ATTACKER_IP" dest_ip="WEBSERVER_IP"
| stats count by uri
| sort -count
```
**Signs of Scanning:**
- Acunetix / Nmap / Nikto in user_agent
- Many different URLs being hit
- Lots of 404 errors

#### 4B — Detect Brute Force Attack
```splunk
index=* dest_ip="WEBSERVER_IP" http_method=POST
| stats count by src_ip
| sort -count
```
**Signs of Brute Force:**
- Same IP, hundreds/thousands of POST requests
- Same login URL repeated
- Different passwords in form_data each time
- Mostly 401/403 responses, then eventually 200 = SUCCESS

#### 4C — Detect File Uploads (Malware)
```splunk
index=* dest_ip="WEBSERVER_IP" http_method=POST
| search *.exe OR *.php OR *.asp OR *.jsp OR *.bat OR *.ps1
| table _time, src_ip, url, form_data
```
**Signs of Malicious Upload:**
- POST request with executable file extension
- Uploaded after successful brute force
- Came from known attacker IP

#### 4D — Detect Web Defacement
```splunk
index=* c_ip="WEBSERVER_IP" sourcetype=stream:http
| table _time, url, s_ip, s_dns
| sort _time
```
> Remember: Web server is now the CLIENT pulling the defacement file!

#### 4E — Detect Data Exfiltration
```splunk
index=* src_ip="WEBSERVER_IP"
| stats sum(bytes_out) by dest_ip
| sort -sum(bytes_out)
```
**Signs of Exfiltration:**
- Large outbound data transfers
- Server sending to unknown IPs
- Unusual outbound connections at odd hours

---

### Phase 5 — Build Attack Timeline
```splunk
index=* dest_ip="WEBSERVER_IP" OR src_ip="WEBSERVER_IP"
| table _time, src_ip, dest_ip, http_method, uri, status
| sort _time
```

**Timeline Template:**
```
TIME     EVENT
─────────────────────────────────────────
HH:MM    Attacker began reconnaissance/scanning
HH:MM    Scanning completed
HH:MM    Brute force attack started
HH:MM    Brute force succeeded (status=200)
HH:MM    Malicious file uploaded
HH:MM    Web server downloaded defacement file
HH:MM    Website defaced / Impact achieved
```

---

### Phase 6 — Identify All IOCs
```splunk
-- IP Addresses
index=* dest_ip="WEBSERVER_IP"
| stats count by src_ip
| sort -count

-- Domain Names (DNS lookups from server)
index=* src_ip="WEBSERVER_IP" sourcetype=stream:dns
| table _time, query
| sort _time

-- File Names
index=* dest_ip="WEBSERVER_IP"
| rex field=url "\/(?<filename>[^\/]+\.\w+)$"
| stats count by filename
| sort -count

-- File Hashes (from firewall logs)
index=* "SUSPICIOUS_FILENAME"
sourcetype=fgt_utm
| table _time, filename, file_hash, src, dst

-- URLs accessed
index=* dest_ip="WEBSERVER_IP"
| stats count by url
| sort -count
```

---

### Phase 7 — Confirm Attack Success
```splunk
index=* src_ip="ATTACKER_IP" dest_ip="WEBSERVER_IP"
http_method=POST
| table _time, uri, status, form_data
| sort _time
```
> Look for `status=200` after many failures = attacker got in!

---

### Phase 8 — Containment Actions
```
IMMEDIATE STEPS:
─────────────────────────────────────────
→ Block attacker IP at firewall
→ Reset all compromised passwords
→ Take affected system offline if needed
→ Preserve logs as evidence (do NOT delete)
→ Notify L2 / Manager immediately
→ Create incident ticket
→ Isolate affected system from network
```

---

## SPL Query Cheat Sheet

### Basic Commands
```splunk
| stats count by FIELD        -- Count events grouped by field
| sort -count                 -- Sort highest to lowest
| sort +count                 -- Sort lowest to highest
| table FIELD1, FIELD2        -- Show only specific fields
| search KEYWORD              -- Filter results by keyword
| rex field=X "PATTERN"       -- Extract new field using regex
| timechart count by X        -- Show event count over time
| dedup FIELD                 -- Remove duplicate values
| head 10                     -- Show first 10 results
| tail 10                     -- Show last 10 results
| where count > 100           -- Filter by numeric condition
| rename FIELD as NEW_NAME    -- Rename a field
| eval NEW=FIELD1+FIELD2      -- Create calculated field
```

### Common Investigation Queries

**Find all sourcetypes for a domain:**
```splunk
index=* "target-website.com"
| stats count by sourcetype
| sort -count
```

**Find web server IP:**
```splunk
index=* "target-website.com" sourcetype=stream:http
| stats count by dest_ip
| sort -count
```

**Find top attacking IPs:**
```splunk
index=* dest_ip="WEBSERVER_IP"
| stats count by src_ip
| sort -count
```

**Find all POST requests (potential brute force/uploads):**
```splunk
index=* dest_ip="WEBSERVER_IP" http_method=POST
| stats count by src_ip, uri
| sort -count
```

**Find uploaded executables:**
```splunk
index=* dest_ip="WEBSERVER_IP" http_method=POST
| search *.exe OR *.php OR *.asp OR *.bat OR *.ps1
| table _time, src_ip, url, form_data
```

**Find files downloaded by web server:**
```splunk
index=* c_ip="WEBSERVER_IP" sourcetype=stream:http
| search url=*.jpeg OR url=*.jpg OR url=*.png OR url=*.exe
| table _time, url, s_ip, s_dns
```

**Find brute force attempts with outcome:**
```splunk
index=* src_ip="ATTACKER_IP" dest_ip="WEBSERVER_IP"
http_method=POST
| table _time, uri, status, form_data
| sort _time
```

**DNS lookups from web server (C2 detection):**
```splunk
index=* src_ip="WEBSERVER_IP" sourcetype=stream:dns
| table _time, query, dest_ip
| sort _time
```

**Check file hash in firewall logs:**
```splunk
index=* sourcetype=fgt_utm "FILENAME.exe"
| table _time, src, filename, file_hash, msg
```

---

## Log Sources Reference

| Log Source | Best Used For |
|------------|---------------|
| `stream:http` | Web traffic, POST requests, file uploads, user agents |
| `suricata` | IDS/IPS alerts, suspicious traffic patterns |
| `fgt_utm` | Firewall blocks, file hashes, AV detections |
| `stream:dns` | Domain lookups, C2 communication detection |
| `winEventLog` | Windows logins, process execution, account changes |
| `iis` | IIS web server access logs |
| `syslog` | Linux/Unix system events |
| `xmlwineventlog` | Advanced Windows event logs |

---

## HTTP Status Codes

| Code | Meaning | Significance in Attacks |
|------|---------|------------------------|
| **200** | OK / Success | After many failures = attacker succeeded! |
| **301** | Moved Permanently | Redirect |
| **302** | Found / Redirect | Redirect |
| **303** | See Other | Redirect after POST |
| **400** | Bad Request | Malformed request |
| **401** | Unauthorized | Failed login attempt |
| **403** | Forbidden | Access denied / failed attempt |
| **404** | Not Found | Scanning for files that don't exist |
| **500** | Server Error | Possible exploit attempt |
| **503** | Service Unavailable | Possible DoS attack |

---

## Red Flags Cheat Sheet

### Network Red Flags
```
→ Port scanning (many different ports/URIs hit)
→ Very high volume of requests from single IP
→ Requests at unusual hours (2AM - 5AM)
→ Traffic from foreign/unexpected countries
→ IP already known as malicious (check VirusTotal)
→ Scanning tool user agents (Acunetix, Nmap, Nikto)
→ Web server making unexpected OUTBOUND connections
→ Large amounts of data leaving the network
```

### File Red Flags
```
→ Executable files uploaded (.exe .bat .ps1 .dll)
→ Web shells uploaded (.php .asp .aspx .jsp)
→ Files with random/suspicious names (e.g. 3791.exe)
→ Files uploaded via POST to CMS/admin panel
→ Image files downloaded by the server itself
→ Files downloaded from unknown external domains
```

### Login / Authentication Red Flags
```
→ Hundreds/thousands of failed logins from same IP
→ Login attempts at unusual times
→ Login from unexpected geographic location
→ Multiple different usernames being tried
→ Login immediately followed by file upload
→ Admin panel accessed after brute force activity
```

### Scanning Red Flags
```
→ User-Agent contains: Acunetix, Nikto, Nmap, sqlmap
→ Sequential URL patterns (trying /admin, /backup, /config)
→ Many 404 responses in short timeframe
→ Requests to common vulnerability paths
   (/wp-admin, /joomla/administrator, /.git, /etc/passwd)
```

---

## IOC Tracking Template

```
====================================================
INCIDENT IOC TRACKER
====================================================
Incident ID   : INC-XXXX
Date          : YYYY-MM-DD
Analyst       : Your Name

IP ADDRESSES:
─────────────────────────────────────────
[ ] Attacker IP 1  : _______________
[ ] Attacker IP 2  : _______________
[ ] Web Server IP  : _______________
[ ] C2 Server IP   : _______________

DOMAIN NAMES:
─────────────────────────────────────────
[ ] Attacker Domain : _______________
[ ] C2 Domain       : _______________
[ ] Staging Domain  : _______________

FILES:
─────────────────────────────────────────
[ ] Malware Name    : _______________
[ ] Defacement File : _______________
[ ] File Hash (MD5) : _______________
[ ] File Hash (SHA1): _______________

URLS:
─────────────────────────────────────────
[ ] Attack URL      : _______________
[ ] Download URL    : _______________

TOOLS USED BY ATTACKER:
─────────────────────────────────────────
[ ] Scanner         : _______________
[ ] Exploit         : _______________
[ ] Malware Type    : _______________
====================================================
```

---

## Incident Report Template

```
====================================================
INCIDENT REPORT
====================================================
Date/Time Detected  : YYYY-MM-DD HH:MM
Incident ID         : INC-XXXX
Severity            : Critical / High / Medium / Low
Analyst             : Your Name
Status              : Open / Contained / Closed

─────────────────────────────────────────
EXECUTIVE SUMMARY
─────────────────────────────────────────
[2-3 sentence description of what happened]

─────────────────────────────────────────
VICTIM DETAILS
─────────────────────────────────────────
IP Address    : 
Hostname      : 
OS / Software : 
Location      : 

─────────────────────────────────────────
ATTACKER DETAILS
─────────────────────────────────────────
IP Address    : 
Country       : 
Threat Group  : 
Tools Used    : 

─────────────────────────────────────────
ATTACK TIMELINE
─────────────────────────────────────────
[TIME] - [EVENT]
[TIME] - [EVENT]
[TIME] - [EVENT]
[TIME] - [EVENT]
[TIME] - [EVENT]

─────────────────────────────────────────
INDICATORS OF COMPROMISE (IOCs)
─────────────────────────────────────────
IPs       : 
Domains   : 
Files     : 
Hashes    : 
URLs      : 

─────────────────────────────────────────
ACTIONS TAKEN
─────────────────────────────────────────
[ ] Attacker IP blocked at firewall
[ ] Compromised passwords reset
[ ] System isolated from network
[ ] Evidence/logs preserved
[ ] Escalated to L2/Manager
[ ] Ticket created: [TICKET-ID]

─────────────────────────────────────────
RECOMMENDATIONS
─────────────────────────────────────────
1. 
2. 
3. 

─────────────────────────────────────────
ESCALATION
─────────────────────────────────────────
Escalated To  : 
Escalated At  : 
Notes         : 
====================================================
```

---

## External Tools

| Tool | URL | Used For |
|------|-----|---------|
| **VirusTotal** | virustotal.com | Check IPs, files, domains for malware |
| **AbuseIPDB** | abuseipdb.com | Check if IP has been reported |
| **Shodan** | shodan.io | See what services run on an IP |
| **Whois** | whois.domaintools.com | Domain ownership/registration info |
| **IBM X-Force** | exchange.xforce.ibmcloud.com | Threat intelligence |
| **ThreatCrowd** | threatcrowd.org | Threat research and correlation |
| **URLScan** | urlscan.io | Scan and analyze suspicious URLs |
| **Hybrid Analysis** | hybrid-analysis.com | Malware sandbox analysis |
| **MXToolbox** | mxtoolbox.com | DNS/email header analysis |
| **CyberChef** | gchq.github.io/CyberChef | Decode/analyse data |
| **MITRE ATT&CK** | attack.mitre.org | Map attack techniques |

---

## What is a Playbook?

A **Playbook** is a step-by-step guide that tells SOC analysts exactly what to do when a specific alert fires.

```
Think of it like a recipe:
  Recipe   = "If you want pasta, do THIS"
  Playbook = "If you see brute force, do THIS"
```

### Example — Brute Force Playbook:
```
ALERT: Multiple failed logins detected
──────────────────────────────────────
STEP 1: How many attempts?
        < 10   → Probably normal, close ticket
        > 100  → Continue to Step 2

STEP 2: Is the IP malicious?
        → Check VirusTotal
        → Check AbuseIPDB
        Known bad? → Block IP, escalate to L2
        Unknown?   → Continue to Step 3

STEP 3: Did they succeed?
        → Look for status=200 after POST requests
        Succeeded? → ESCALATE TO L2 IMMEDIATELY!
        Failed?    → Monitor and document

STEP 4: Document in ticket
        → Source IP, Time, Attempts, Action taken
```

### Common Playbook Types:
- Brute Force Playbook
- Phishing Playbook
- Malware Detection Playbook
- Web Defacement Playbook
- Ransomware Playbook
- Data Exfiltration Playbook
- Insider Threat Playbook

---

## SOC Career Path

```
Entry Level
    │
    ▼
SOC L1 Analyst (0–2 years)
    │  → Monitor alerts 24/7
    │  → Basic Splunk queries
    │  → Follow playbooks
    │  → Triage and escalate
    │
    ▼
SOC L2 Analyst (2–4 years)
    │  → Deep log analysis
    │  → Incident response
    │  → Complex SPL queries
    │  → Malware identification
    │
    ▼
SOC L3 / Threat Hunter (4+ years)
    │  → Proactive threat hunting
    │  → Advanced malware analysis
    │  → Write detection rules
    │  → Reverse engineering
    │
    ▼
Security Engineer / IR Lead
    │
    ▼
CISO / Security Architect
```

---

## Golden Rules

```
RULE 1  → Always start BROAD then NARROW your search
RULE 2  → Never assume — always verify with evidence
RULE 3  → Document EVERYTHING you do, even dead ends
RULE 4  → When in doubt, ESCALATE to L2
RULE 5  → Check BOTH directions of traffic (in AND out)
RULE 6  → Timeline is EVERYTHING in an investigation
RULE 7  → One IOC always leads to another
RULE 8  → Always verify IPs/files with external tools
RULE 9  → Weird outbound traffic = possibly compromised
RULE 10 → Trust the logs, not your assumptions
```

---

## Quick Reference — Investigation Kickoff

When you get an alert and don't know where to start:

```
1. WHAT am I looking for?
   → IP? File? Domain? Login? Action?

2. WHO is involved?
   → Attacker? Web server? Both?

3. WHAT log source has the data?
   → stream:http? suricata? fgt_utm?

4. Write a BROAD query first
   → index=* "keyword" | stats count by sourcetype

5. NARROW it down
   → Add filters: src_ip, dest_ip, http_method

6. TABLE the important fields
   → | table _time, src_ip, dest_ip, url, status

7. SORT by time to build timeline
   → | sort _time
```

---

*Guide created for SOC L1/L2 analysts — based on real-world investigation workflows and Splunk BOTSv1 training.*  
*Use this as a starting point and adapt queries to your environment.*
