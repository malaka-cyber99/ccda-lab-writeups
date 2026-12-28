# CCDA Lab Write-ups 🛡️

My hands-on investigation write-ups from the **CyberWarFare Labs Certified Cyber Defense Analyst (CCDA)** cyber range.

Each write-up follows a real SOC analyst workflow, **alert → evidence collection → analysis → findings → verdict → response**, using tools like **TheHive**, **Kali Linux**, **MXToolbox** and **VirusTotal**.

> All write-ups are in my own words. They contain no lab credentials, VPN files or official course material. Indicators are **defanged** (`hxxp`, `[.]`) to prevent accidental clicks.

---

## 📂 Labs

### 🎣 Phishing Investigation
| # | Lab | Verdict | Write-up |
|---|---|---|---|
| 01 | Email Header Analysis | ✅ True Positive: Credential Phishing | [Read](phishing-investigation/01-email-header-analysis.md) |
| 02 | Credential Phishing Investigation | ✅ True Positive: Credential Phishing | [Read](phishing-investigation/02-credential-phishing.md) |
| 03 | Suspicious Attachment Phishing Investigation | ✅ True Positive: Malicious PDF | [Read](phishing-investigation/03-suspicious-attachment-phishing.md) |
| 04 | Suspicious Macros Phishing Investigation | ✅ True Positive: Macro → Reverse Shell | [Read](phishing-investigation/04-macro-phishing.md) |

### 🌐 Web Attack Investigation
⏳ Coming soon

### 🔌 Network Attack Investigation
⏳ Coming soon

### 💻 Host Attack Investigation
⏳ Coming soon

### 📁 File Integrity Monitoring
⏳ Coming soon

---

## 🧰 Skills Demonstrated
- Email header analysis (`Received` chain, `Return-Path`, `Message-ID`)
- Sender authentication: **SPF, DKIM, DMARC**
- URL and file reputation analysis (VirusTotal)
- Sandboxed URL analysis and redirect tracing (urlscan.io)
- Evidence integrity with SHA256 hashing, and domain ownership checks with WHOIS
- Static PDF malware analysis (`pdfid`, `pdf-parser`) and safe MIME attachment extraction
- IP reputation analysis (VirusTotal, AbuseIPDB)
- Office macro analysis (`olevba`) and Base64 PowerShell payload decoding
- Incident case management in **TheHive**
- IOC extraction and defanging
- **MITRE ATT&CK** mapping
- Containment and response recommendations

---

## 👤 About Me
Cyber Security undergraduate building toward **SOC Analyst** and **Penetration Tester** roles.

- GitHub: [@malaka-cyber99](https://github.com/malaka-cyber99)
- More investigations: [SOC Analyst Casebook](https://github.com/malaka-cyber99/soc-analyst-casebook)
