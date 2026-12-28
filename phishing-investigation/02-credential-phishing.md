# Case 02: Credential Phishing Investigation (URL Analysis)

| Field | Detail |
|---|---|
| **Case type** | Phishing investigation: credential phishing / malicious URL |
| **Severity** | Medium |
| **Verdict** | ✅ True Positive: Credential Phishing |
| **Environment** | CyberWarFare Labs CCDA cyber range (TheHive 5 incident management) |
| **Tools** | TheHive, Kali Linux (`sha256sum`, `whois`), urlscan.io, VirusTotal, MXToolbox |
| **Analyst** | Malaka ([@malaka-cyber99](https://github.com/malaka-cyber99)) |

---

## 1. Scenario

TheHive case **"Credential Phishing Investigation"** contained an email attachment named `Password Reset for Your Microsoft Account.eml`.

**Goal:** this lab focuses on the **embedded link**. Where does it lead, is it a credential-harvesting page, and what should we block?

---

## 2. Investigation Steps

### Step 1: Collect the evidence and check whether it's new
The attachment had the **same file name and size** as the email from [Case 01](01-email-header-analysis.md). A matching name doesn't prove matching content, so I compared hashes:

```bash
sha256sum *.eml
```

```
fe2fe7018a4f568d2324f5d13967d84c3a8e739a401d10638e5187333ca26920  Password Reset for Your Microsoft Account(1).eml
fe2fe7018a4f568d2324f5d13967d84c3a8e739a401d10638e5187333ca26920  Password Reset for Your Microsoft Account.eml
```

**Result:** identical SHA256 hashes. This is **the same email** as Case 01, so the header analysis carries over:

| Item | Result (from Case 01) |
|---|---|
| Sender | `password-reset@microsoft[.]xyz` (spoofed) |
| Receiver | `bt-emp01@localhost` |
| SPF / DKIM / DMARC | ❌ / ❌ / ❌ |
| Attachment | None |

![SHA256 comparison of both .eml files](images/02-hash-compare.png)

### Step 2: Check the sender domain's reputation
```bash
whois microsoft.xyz | grep -iE "registrar:|registrant organization|creation date|name server"
```

| Source | Result |
|---|---|
| WHOIS | Registrar **MarkMonitor Inc.**, name servers **Azure DNS**, created **2014** |
| VirusTotal | **0/92**, with 1 vendor (Forcepoint) flagging it as **Suspicious**; tagged `top-1M` |

**Sender domain reputation: Suspicious.** The domain is very likely a Microsoft defensive registration that the attacker **spoofed**. It isn't attacker infrastructure, so the right control is DMARC enforcement, not blocking the domain.

![VirusTotal domain report for microsoft.xyz](images/02-vt-domain.png)

### Step 3: Extract the URL without clicking it
From the email body (defanged):
```
hxxps://pub-24defbba853941b19704c31f31081a4d[.]r2[.]dev/owai[.]htm
```
- `*.r2.dev` is **Cloudflare R2** public object storage: free, anonymous and often abused for phishing kits.
- `owai.htm` points to an **Outlook Web Access (OWA)** themed page.

### Step 4: Identify the redirection with urlscan.io
urlscan.io loads a page in a sandbox and records screenshots, redirects and every domain/IP it contacts, so the analyst never visits the link.

I used **Search** rather than a new **Scan**, because the domain had **28 historical scans**. Comparing them was informative:

| Scan | URL | Result |
|---|---|---|
| Root path (`/`) | `pub-24defbba…r2.dev/` | **Error 404**: object not found, no verdict |
| Phishing path | `pub-24defbba…r2.dev/owai.htm` | Page title **"Suspected Phishing \| Cloudflare"**. Verdict: **Potentially Malicious** |
| Earliest scans (2023) | `…/owai.htm` | Fake **Outlook sign-in** page (per historical results) |

**Interpretation:**
- The page originally served a **fake Outlook login form** to harvest credentials.
- **Cloudflare (the hosting provider) has since flagged it**, and it now shows a phishing warning interstitial instead.
- A page being offline today **doesn't make the incident harmless**: the email was sent while the page was live.

![urlscan.io result for owai.htm](images/02-urlscan.png)

### Step 5: Check URL reputation
VirusTotal: **12/93** vendors flag the URL as **Phishing/Malicious** (Kaspersky, ESET, BitDefender, Sophos, Netcraft and others), tagged `phishing`.

---

## 3. Corroboration

Three independent sources agree:

| Source | Verdict |
|---|---|
| VirusTotal | 12/93: Phishing / Malicious |
| urlscan.io | Potentially Malicious |
| Cloudflare (hosting provider) | "Suspected Phishing" warning page |

---

## 4. Findings

| Field | Value |
|---|---|
| **Sender** | `password-reset@microsoft[.]xyz` (spoofed) |
| **Receiver** | `bt-emp01@localhost` |
| **Sender domain reputation** | Suspicious |
| **Attachment** | NA |
| **List of URLs** | `hxxps://pub-24defbba853941b19704c31f31081a4d[.]r2[.]dev/owai[.]htm` |
| **URL reputation** | **Malicious** |
| **Mail header analysis** | SPF ❌ DKIM ❌ DMARC ❌ |
| **Mail categorization** | **Phishing** |
| **Evidence hash (SHA256)** | `fe2fe7018a4f568d2324f5d13967d84c3a8e739a401d10638e5187333ca26920` |

### MITRE ATT&CK Mapping
| Technique | ID |
|---|---|
| Phishing: Spearphishing Link | T1566.002 |
| Phishing for Information: Spearphishing Link | T1598.003 |
| Impersonation | T1656 |
| Acquire Infrastructure: Web Services (Cloudflare R2) | T1583.006 |

---

## 5. Verdict

**True Positive: Credential Phishing.** A spoofed Microsoft password-reset email leads to an OWA-themed credential-harvesting page hosted on Cloudflare R2. Three independent sources confirm it as malicious.

## 6. Recommended Response

1. **Block** the R2 URL at the web proxy / DNS filter.
2. **Check proxy/DNS logs** for any visit to `pub-24defbba853941b19704c31f31081a4d.r2[.]dev`.
3. **If anyone visited it:** reset their password, revoke sessions, enforce MFA, and review sign-in logs.
4. **Enforce DMARC** at the mail gateway so spoofed "Microsoft" mail is quarantined.
5. **Report** the URL to Cloudflare abuse (already actioned by Cloudflare at the time of analysis).

## 7. Lessons Learned

- **Hash evidence before re-analysing it.** One `sha256sum` showed this was the Case 01 email and saved duplicated work.
- **Use sandboxes, not browsers.** urlscan.io showed the page's content and history without any risk.
- **Check historical scans.** Phishing pages are short-lived. The newest scan showed a 404, while older scans showed the real fake login page.
- **Corroborate across sources** instead of relying on one tool's verdict.

---

*This case was completed in a training cyber range. All indicators come from the lab scenario and are shared for educational purposes.*
