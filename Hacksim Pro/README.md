# ⟐ HackSim Pro: Sentinel Matrix Security Suite ⟐

<p align="center">
  <strong>A professional, LIVE, cybersecurity reconnaissance & training platform</strong><br>
  <em>Version 2.0 — Advanced Edition │ Target: Kali Linux</em>
</p>

---

## 🎯 Overview

**HackSim Pro: Sentinel Matrix** is a modular Python cybersecurity suite featuring **8 advanced, unique tools** with **LIVE internet-connected capabilities**. Unlike offline simulators, this tool performs real network queries, live API lookups, and active system reconnaissance on **Kali Linux**.

Built with a premium **Rich-powered terminal UI** featuring matrix rain effects, animated progress bars, and a gamified XP/achievement system.

## ✨ Tools

| # | Tool | Type | Description |
|---|------|------|-------------|
| 1 | 🛡️ **System Recon & Hardening Enforcer** | Local | LIVE monitoring dashboard, CIS benchmark checks, SUID/SGID binary hunting (GTFOBins), suspicious process scanner |
| 2 | 🌐 **Network Threat Radar** | LIVE | Real-time connection monitor, IP geolocation (ip-api.com), ARP spoofing detector, DNS leak/privacy test, listening service audit |
| 3 | 🔬 **Forensic Artifact Collector** | Local | Recently modified file scanner, login history analysis, cron job persistence detection, shell history forensics, USB device tracking, forensic timeline |
| 4 | 🎯 **Vulnerability Recon Engine** | LIVE | NIST NVD API CVE lookups, vulnerability search, installed package audit, default credential scanner, ExploitDB/searchsploit integration |
| 5 | 🕵️ **OSINT & Recon Toolkit** | LIVE | DNS reconnaissance (all record types), WHOIS lookups, SSL/TLS certificate inspection, HTTP security header scoring, subdomain enumeration via Certificate Transparency logs (crt.sh) |
| 6 | 🔐 **Cryptographic Warfare Lab** | Local | AES-256-GCM, ChaCha20-Poly1305, RSA-2048/4096 key generation, digital signatures (RSA-PSS), signature verification, algorithm comparison matrix |
| 7 | 🕸️ **Threat Intelligence Aggregator** | LIVE | Multi-feed threat scoring via AlienVault OTX, ThreatFox, URLhaus APIs for IP/domain/hash reputation, IOC database management |
| 8 | 📡 **Wireless & Bluetooth Recon** | LIVE | WiFi network scanning, rogue AP/evil twin detection, Bluetooth device discovery, wireless security posture audit |

### 🌟 Platform Features
- **LIVE Mode** — Real internet-connected API queries (NVD, OTX, ThreatFox, URLhaus, crt.sh, ip-api)
- **XP & Leveling System** — Earn experience points and level up from Script Kiddie to Elite Operator
- **Achievement Badges** — Unlock achievements by completing security tasks
- **HTML Security Reports** — Generate professional reports
- **Matrix Rain UI** — Premium Rich-powered terminal experience
- **Session Persistence** — Progress saved across sessions

## 🚀 Quick Start

### Prerequisites
- **Kali Linux** (primary target)
- Python 3.8+
- Internet connection (for LIVE tools)

### Installation

```bash
# Clone the repository
cd /opt
git clone <repo-url> HackSim-Pro
cd HackSim-Pro

# Create virtual environment (recommended)
python3 -m venv venv
source venv/bin/activate

# Install dependencies
pip install -r requirements.txt
```

### Run

```bash
python3 hacksim_pro.py
```

### Run with sudo (recommended for full access)

```bash
sudo python3 hacksim_pro.py
```

> **Note:** Some tools (SUID scanner, ARP table, Bluetooth, WiFi scan) require root/sudo for full functionality.

## 📁 Project Structure

```
HackSim Pro/
├── hacksim_pro.py              # Main launcher
├── requirements.txt            # Python dependencies
├── README.md                   # This file
├── deep-research-report.md     # Project specification
├── data/                       # Runtime data (auto-created)
│   ├── session.json            # Operator profile & XP
│   ├── ioc_database.json       # IOC entries
│   ├── aes_encrypted.json      # Crypto lab output
│   ├── rsa_private.pem         # RSA key pair
│   ├── rsa_public.pem
│   └── security_report.html    # Generated reports
├── modules/
│   ├── system_audit.py         # Tool 1: System Recon
│   ├── password_lab.py         # Tool 2: Network Threat Radar
│   ├── file_integrity.py       # Tool 3: Forensic Collector
│   ├── log_analyzer.py         # Tool 4: Vulnerability Recon
│   ├── port_checker.py         # Tool 5: OSINT Toolkit
│   ├── secure_notes.py         # Tool 6: Crypto Warfare Lab
│   ├── backup_manager.py       # Tool 7: Threat Intel Aggregator
│   └── security_quiz.py        # Tool 8: Wireless Recon
├── utils/
│   └── ui_helpers.py           # Shared UI framework
└── tests/
```

## 🔧 Dependencies

| Package | Purpose |
|---------|---------|
| `psutil` | System monitoring, process enumeration, network connections |
| `cryptography` | AES-GCM, ChaCha20-Poly1305, RSA, Fernet, PBKDF2 |
| `colorama` | Cross-platform terminal colors |
| `tabulate` | Data table formatting |
| `rich` | Premium terminal UI (panels, tables, progress bars, live displays) |

### Kali-Specific Tools (pre-installed on Kali)
- `dig`, `nslookup` — DNS reconnaissance
- `whois` — Domain registration lookup
- `searchsploit` — ExploitDB search (from `exploitdb` package)
- `nmcli` — WiFi network management
- `iw`, `iwconfig` — Wireless interface tools
- `hcitool`, `bluetoothctl` — Bluetooth scanning
- `arp`, `ip neigh` — ARP table inspection

## 🌐 Live API Integrations

| API | Purpose | Auth Required |
|-----|---------|:---:|
| NIST NVD | CVE lookup & vulnerability search | No |
| AlienVault OTX | Threat intelligence pulses | No |
| ThreatFox (abuse.ch) | IOC database queries | No |
| URLhaus (abuse.ch) | Malware URL database | No |
| crt.sh | Certificate Transparency log search | No |
| ip-api.com | IP geolocation | No |

## 🛡️ Security Model

- **Local operations** are restricted to localhost only
- **LIVE operations** only perform read-only API queries — no attacks
- **Port scanning** targets 127.0.0.1 only
- **WiFi scanning** is passive (no deauth, no injection)
- **Encryption** uses industry-standard algorithms (AES-256-GCM, ChaCha20, RSA-PSS)
- **Key Derivation** uses PBKDF2-SHA256 with 480,000 iterations

## 📚 Learning Outcomes

After using this suite, you will be able to:

1. ✅ Perform CIS benchmark hardening audits on Linux systems
2. ✅ Monitor live network connections and detect ARP spoofing
3. ✅ Collect and analyze forensic artifacts from a compromised system
4. ✅ Look up CVEs and vulnerabilities via the NIST NVD API
5. ✅ Conduct OSINT reconnaissance (DNS, WHOIS, SSL, subdomains)
6. ✅ Use modern cryptographic algorithms (AES-GCM, ChaCha20, RSA)
7. ✅ Query threat intelligence feeds to assess IP/domain/hash reputation
8. ✅ Scan and audit wireless networks for security vulnerabilities

---

<p align="center">
  <strong>⟐ Sentinel Matrix Security Suite ⟐</strong><br>
  <em>Stay secure. Stay vigilant. Stay learning.</em><br>
  <em>Target Platform: Kali Linux │ LIVE Mode Enabled</em>
</p>
