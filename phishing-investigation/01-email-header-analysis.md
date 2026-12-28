# Case 01: Microsoft Password-Reset Phishing (Email Header Analysis)

| Field | Detail |
|---|---|
| **Case type** | Phishing investigation: email header analysis |
| **Severity** | Medium |
| **Verdict** | ✅ True Positive: Credential Phishing |
| **Environment** | CyberWarFare Labs CCDA cyber range (TheHive 5 incident management) |
| **Tools** | TheHive, Kali Linux (`cat`, `grep`), MXToolbox Email Header Analyzer, VirusTotal |
| **Analyst** | Malaka ([@malaka-cyber99](https://github.com/malaka-cyber99)) |

---

## 1. Scenario

A user mailbox (`bt-emp01`) received an email that claimed to come from Microsoft and asked the user to reset their account password. An alert was raised in TheHive as **"Email Spoofing Activity detected"**, with the original message attached as an `.eml` file.

**Goal:** decide whether the email is legitimate, identify its real source and any malicious indicators, and recommend containment.

---

## 2. Investigation Steps

### Step 1: Collect the evidence
I downloaded the raw email (`Password Reset for Your Microsoft Account.eml`, MIME type `message/rfc822`) from the case's **Attachments** tab in TheHive.

> I read the file as **plain text**, not in a mail client. Opening it in Thunderbird or Outlook could load remote content or tracking pixels and tell the attacker the email was opened.

![TheHive case attachment](images/01-thehive-attachment.png)

```bash
cat "Password Reset for Your Microsoft Account.eml"
```

![Raw email headers in the terminal](images/01-eml-headers.png)

### Step 2: Examine the sender
```
Return-Path: <password-reset@microsoft.xyz>
From: password-reset@microsoft.xyz
Message-Id: <20231228034239.1F74840704@BT-EMP01>
```

| Observation | Why it matters |
|---|---|
| Sender domain is `microsoft.xyz`, not Microsoft's usual `microsoft.com` | An unusual sending domain for a "Microsoft" password reset |
| `Return-Path` matches `From` | Both were simply written by the sender. The SMTP envelope and headers aren't verified by default (see Step 5) |
| `Message-Id` host is `BT-EMP01` | Real Microsoft mail carries Microsoft infrastructure in the Message-ID |

**Who owns `microsoft.xyz`?** I checked before assuming it was attacker infrastructure:

```bash
whois microsoft.xyz | grep -iE "registrar:|registrant organization|creation date|name server"
```

| WHOIS / reputation data | Meaning |
|---|---|
| Registrar: **MarkMonitor Inc.** | A brand-protection registrar used by large enterprises |
| Name servers: **`*.azure-dns.*`** | Microsoft's own Azure DNS service |
| Created: **2014** | A long-standing domain. Throwaway phishing domains are usually days or weeks old |
| VirusTotal: **0/92** (1 vendor: *Suspicious*), tagged `top-1M` | Not known as malicious infrastructure |

**Conclusion:** `microsoft.xyz` is very likely a **defensive registration owned by Microsoft**. The registrant is privacy-redacted, so this is a strong inference rather than proof. The attacker didn't register it. They **spoofed** a Microsoft-owned domain in the `From` and `Return-Path` headers, which is why every authentication check fails (Step 5).

### Step 3: Identify the recipient
```
X-Original-To: bt-emp01@localhost
Delivered-To: bt-emp01@localhost
```
The receiving mail server writes both fields, so they're reliable. There's no `To:` header, but the body also references `emp01@localhost`, which confirms **Emp01** as the target.

### Step 4: Trace the delivery path
```
Received: from localhost (localhost [127.0.0.1])
        by BT-EMP01 (Postfix) with ESMTP id 1F74840704
        for <bt-emp01@localhost>; Thu, 28 Dec 2023 09:12:27 +0530 (IST)
```
- There is only **one hop**, from `127.0.0.1` (localhost), with a relay delay of 0 seconds.
- The message was injected **locally** in the lab environment, so there's **no external originating IP** to attribute.
- In a production incident, I would read the `Received:` chain **bottom to top** to find the first external hop.

### Step 5: Check sender authentication (SPF / DKIM / DMARC)
I pasted the headers into the **MXToolbox Email Header Analyzer**.

| Check | Result |
|---|---|
| SPF Authenticated | ❌ Fail |
| SPF Alignment | ❌ Fail |
| DKIM Authenticated | ❌ Fail (no `DKIM-Signature` header present) |
| DKIM Alignment | ❌ Fail |
| **DMARC Compliant** | ❌ **Fail** |

![MXToolbox header analysis: all checks failed](images/01-mxtoolbox.png)

**Interpretation:** DMARC needs SPF *or* DKIM to pass **and** to align with the `From` domain. Nothing passed, so the message is **unauthenticated**. Legitimate Microsoft mail passes all of these.

### Step 6: Analyse the content
The body uses classic social-engineering techniques:
- **Generic greeting** ("Dear Emp01")
- **Pretext** of a password reset the user never requested
- **Call to action**: a "Password Reset Link"
- **Odd sign-off** ("Team Microsoft")

Embedded link (defanged):
```
hxxps://pub-24defbba853941b19704c31f31081a4d[.]r2[.]dev/owai[.]htm
```
- `*.r2.dev` is **Cloudflare R2** public object storage. It's free, anonymous and commonly abused to host phishing kits.
- `owai.htm` suggests an **Outlook Web Access (OWA)** themed fake login page built to harvest credentials.

### Step 7: Check URL reputation
I looked up the URL on **VirusTotal**. I submitted it for lookup only and never opened it in a browser.

| Result | Detail |
|---|---|
| Detections | **12 / 93** vendors |
| Verdicts | Phishing / Malicious (e.g. Kaspersky, ESET, BitDefender, Sophos, Netcraft) |
| Tags | `phishing`, `blocked-waf` |
| Resolved IP | `104.18.95.41` (shared **Cloudflare** infrastructure) |
| Current behaviour | Redirects to a Cloudflare challenge page, so the content has likely been blocked or taken down |

![VirusTotal URL report: 12/93 detections](images/01-virustotal.png)

> **Note:** 81 vendors reported "clean". That doesn't mean safe, because many vendors have no data on a given URL. Several reputable vendors agreeing on *phishing* is enough to classify it as **malicious**.

---

## 3. Findings

| Field | Value |
|---|---|
| **Impersonated brand** | Microsoft |
| **Sender** | `password-reset@microsoft[.]xyz` (**spoofed**: domain likely Microsoft-owned) |
| **Sender domain reputation** | Suspicious (VirusTotal 0/92, 1 vendor flags it as *Suspicious*) |
| **Recipient** | `bt-emp01@localhost` |
| **Authentication** | SPF ❌ DKIM ❌ DMARC ❌ |
| **List of URLs** | `hxxps://pub-24defbba853941b19704c31f31081a4d[.]r2[.]dev/owai[.]htm` |
| **List of IPs** | NA (only `127.0.0.1`. The Cloudflare IP is shared hosting and not attacker-owned) |
| **URL reputation** | **Malicious** |
| **Attachment type** | NA |
| **Attachment reputation** | NA |
| **Mail categorization** | **Phishing** |

### Indicators of Compromise (defanged)
| Type | Indicator | Action |
|---|---|---|
| URL | `hxxps://pub-24defbba853941b19704c31f31081a4d[.]r2[.]dev/owai[.]htm` | Block at web proxy / DNS filter |
| Email (spoofed) | `password-reset@microsoft[.]xyz` | Quarantine mail using this sender that **fails DMARC** |
| Subject | `Password Reset for Your Microsoft Account` | Hunt for other copies in mail logs |

> ⚠️ I deliberately did **not** list these as blockable IOCs:
> - **`104.18.95.41`**: a shared Cloudflare address. Blocking it would disrupt many legitimate websites.
> - **`microsoft[.]xyz` (whole domain)**: it's likely owned by Microsoft and was only spoofed. The right control is enforcing **DMARC** (reject or quarantine unauthenticated mail), not blocking a legitimate company's domain.

### MITRE ATT&CK Mapping
| Technique | ID |
|---|---|
| Phishing: Spearphishing Link | T1566.002 |
| Phishing for Information: Spearphishing Link | T1598.003 |
| Impersonation (spoofed Microsoft sender) | T1656 |
| Acquire Infrastructure: Web Services (Cloudflare R2 hosting) | T1583.006 |

---

## 4. Verdict

**True Positive: Credential Phishing.** The email impersonates Microsoft by spoofing a Microsoft-owned domain, fails every sender-authentication check, and links to a VirusTotal-confirmed phishing page that is likely an OWA credential harvester.

---

## 5. Recommended Response

1. **Contain:** block the phishing URL at the web proxy / DNS filter, and make sure the mail gateway **enforces DMARC** so spoofed mail is rejected or quarantined.
2. **Scope:** search mail logs for other messages with this sender, subject or R2 URL, and purge them from every mailbox.
3. **Check for compromise:** review proxy and DNS logs to see whether Emp01 (or anyone else) visited the URL.
4. **If the link was clicked:** reset the user's password right away, revoke active sessions, enforce MFA, and review sign-in logs for unusual activity.
5. **Awareness:** brief the user and report the URL to Cloudflare's abuse team.

---

## 6. Lessons Learned

- **Verify before you assume.** I first took `microsoft.xyz` for an attacker-registered lookalike. WHOIS (MarkMonitor, Azure DNS, registered 2014) showed it's almost certainly Microsoft's own defensive registration, which was **spoofed**. The verdict didn't change, but the IOCs and recommended controls did.
- **SPF/DKIM/DMARC results are strong evidence.** A DMARC fail on a "Microsoft" email is a major red flag.
- **Never open suspicious links or emails directly.** Read the `.eml` as text and use reputation services (VirusTotal) for URLs.
- **Not every IP is an IOC.** Shared CDN/cloud IPs must not be blocked.
- **Defang indicators** (`hxxp`, `[.]`) in reports so nobody clicks them by accident.

---

*This case was completed in a training cyber range. All indicators come from the lab scenario and are shared for educational purposes.*
