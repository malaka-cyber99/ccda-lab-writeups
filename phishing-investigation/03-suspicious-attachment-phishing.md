# Case 03: Suspicious Attachment Phishing (Malicious PDF)

| Field | Detail |
|---|---|
| **Case type** | Phishing investigation: malicious attachment (PDF) |
| **Severity** | Medium |
| **Verdict** | ✅ True Positive: Phishing with a malicious PDF |
| **Environment** | CyberWarFare Labs CCDA cyber range (TheHive 5 incident management) |
| **Tools** | TheHive, Kali Linux (`python3`, `file`, `sha256sum`, `pdfid`, `pdf-parser`), VirusTotal, AbuseIPDB, MXToolbox |
| **Analyst** | Malaka ([@malaka-cyber99](https://github.com/malaka-cyber99)) |
| **Date of analysis** | 28 December 2026 |

---

## 1. Scenario

TheHive case **"Suspicious Attachment Phishing Investigation"** contained a reported email with a file attached.

**Goal:** analyse the attachment **without opening it**, decide whether it's malicious, and extract the indicators.

> 🔒 **Handling:** I treated the attachment as live malware. All work was done inside a Kali VM, in a separate working folder (`~/lab03`), using static analysis only. The PDF was never opened in a viewer.

---

## 2. Investigation Steps

### Step 1: Review the email
I downloaded the `.eml` from TheHive's **Attachments** tab, copied it to an isolated folder under a simple name, and read the headers as plain text:

```bash
mkdir -p ~/lab03 && cp ~/Downloads/Congrat*.eml ~/lab03/case04.eml
sed '/^$/q' ~/lab03/case04.eml      # headers only (stop at the first blank line)
```

![Email headers](images/03-email-headers.png)

| Field | Value | Observation |
|---|---|---|
| From / Return-Path | `support@traveller[.]biz` | Unknown `.biz` sender |
| To / Delivered-To | `bt-emp01@localhost` | Targeted employee: **Emp01** |
| Subject | *Congratulations! You're the Lucky Winner of a Holiday Trip 🌟* | Prize lure |
| X-Mailer | `sendEmail-1.56` | Command-line mailer, typical of scripts rather than a real business |
| Message-ID | `<…-sendEmail@bt-emp01>` | No sender-company infrastructure |
| Received | `localhost [127.0.0.1]` only | Injected locally in the lab, so no external source IP |
| DKIM-Signature | *absent* | Unsigned |

**Social engineering in the body:** an unexpected prize, a direct instruction to *"download the attached file titled Attachment.pdf"*, a generic greeting ("Dear Emp01") and a grammar slip ("Thanks and regard").

**MIME structure:** `multipart/mixed` with two parts: `text/plain` (the message) and `application/pdf; name="Attachment.pdf"`, **base64**-encoded. The base64 starts with `JVBERi0`, which decodes to `%PDF-`, the PDF file signature.

### Step 2: Extract the attachment safely
Rather than saving it from a mail client, I decoded the MIME part directly:

```bash
cd ~/lab03
python3 -I -c "import email; m=email.message_from_binary_file(open('case04.eml','rb')); [open(p.get_filename(),'wb').write(p.get_payload(decode=True)) for p in m.walk() if p.get_filename()]"
file Attachment.pdf
sha256sum Attachment.pdf
```

| Check | Result |
|---|---|
| `file` (real type by content, not extension) | `PDF document, version 1.7, 1 page(s)` |
| Size | 1,033 bytes |
| SHA256 | `435820ac3e9e8318312ea8ab08a061a54fabd23e648b51cd263aba7a77f8338f` |

![Extraction, file type and hash](images/03-extract-hash.png)

### Step 3: Triage the PDF with `pdfid`
```bash
pdfid Attachment.pdf
```
Every high-risk keyword was **0**: `/JS`, `/JavaScript`, `/OpenAction`, `/AA`, `/Launch`, `/EmbeddedFile`, `/XFA`.

⚠️ **This doesn't mean safe.** By default `pdfid` does **not** count `/URI` (link) actions, so a malicious link stays invisible at this stage.

![pdfid output](images/03-pdfid.png)

### Step 4: Inspect the PDF objects with `pdf-parser`
```bash
pdf-parser --search URI Attachment.pdf
```

Two objects work together to form the trap:

**Object 3: the page**
```
/Annots
  << /Type /Annot
     /Subtype /Link
     /A 5 0 R              ← on click, run the action in object 5
     /H /N                 ← no highlight: the link is invisible
     /Rect [0 0 595 842]   ← covers the entire A4 page
  >>
```

**Object 5: the action**
```
<< /Type /Action
   /S /URI
   /URI (https://http:94.102.49.193/test5)
>>
```

**Interpretation:** an **invisible link annotation covers the whole page**, so clicking **anywhere** on the document opens a URL on a **raw IP address**. The visible page content is only `Testcase: 'uri'`, not the "holiday itinerary" the email promised, which nudges the victim to click around. (The URI string is malformed, `https://http:…`, but its intended target, `94.102.49.193/test5`, is clear.)

![pdf-parser output showing objects 3 and 5](images/03-pdf-parser.png)

> The course write-up used `peepdf` (`peepdf -i Attachment.pdf` → `object 5`) and reached the same object and URI. I used `pdf-parser`, which ships with Kali; `peepdf` needs Python 2.

### Step 5: Check the attachment's reputation (hash lookup)
I searched the **SHA256 on VirusTotal** instead of uploading the file.

| Point in time | Detections |
|---|---|
| When the course write-up was produced | **0/61** (clean) |
| **28 Dec 2026** (my analysis) | **9/64**: e.g. Microsoft `Trojan:PDF/MalPDFForm.E`, Sophos `ATK/PDFDl-A`; popular label `trojan.malpdfform/misc` |

**Same file, same hash, different verdict.** A zero score was never proof of safety. Manual object analysis exposed the malicious link even when antivirus engines didn't.

![VirusTotal file report](images/03-vt-file.png)

### Step 6: Check the embedded IP's reputation
| Source | Result |
|---|---|
| **VirusTotal** | **16/92** malicious; community score −4; NL, AS202425 (IP Volume inc). Crowdsourced context: classified as **credential-phishing** infrastructure (ArcSight via Tanner), plus 1,248 malicious events (scanning, brute force, spam relay, remote command execution) reported by Guardpot |
| **AbuseIPDB** | **100% abuse confidence**: 125,980 reports from **1,935 distinct reporters**, latest within the hour. ISP FiberXpress BV, data-centre usage, hostname `cloud.census.shodan.io`, Amsterdam |

**Context:** the hostname suggests the IP is tied to **internet-wide scanning infrastructure**, which explains the very large report volume. Regardless, a document that turns its entire page into an invisible link to a heavily reported raw IP is **malicious by design**.

![VirusTotal IP report](images/03-vt-ip.png)
![AbuseIPDB report](images/03-abuseipdb.png)

### Step 7: Check sender authentication
I ran the headers through the **MXToolbox Email Header Analyzer**:

| Check | Result |
|---|---|
| DMARC Compliant | ❌ **No DMARC record found** |
| SPF Alignment / Authenticated | ❌ / ❌ |
| DKIM Alignment / Authenticated | ❌ / ❌ |

`traveller.biz` publishes **no DMARC policy**, so receiving servers have no instruction to reject mail spoofing it, and the message itself is unauthenticated.

![MXToolbox header analysis](images/03-mxtoolbox.png)

---

## 3. Findings

| Field | Value |
|---|---|
| **Sender** | `support@traveller[.]biz` |
| **Receiver** | `bt-emp01@localhost` |
| **Sender domain reputation** | Suspicious |
| **Attachment** | Yes: `Attachment.pdf` |
| **Attachment type** | **PDF** |
| **Attachment SHA256** | `435820ac3e9e8318312ea8ab08a061a54fabd23e648b51cd263aba7a77f8338f` |
| **Attachment reputation** | **Malicious** (VT 9/64) |
| **List of URLs** | `hxxp://94[.]102[.]49[.]193/test5` (embedded in PDF object 5) |
| **List of IPs** | `94[.]102[.]49[.]193` |
| **URL / IP reputation** | **Malicious** (VT 16/92; AbuseIPDB 100%) |
| **Mail header analysis** | SPF ❌ DKIM ❌ DMARC ❌ (no DMARC record) |
| **Mail categorization** | **Phishing** |

### Indicators of Compromise (defanged)
| Type | Indicator | Action |
|---|---|---|
| File (SHA256) | `435820ac3e9e8318312ea8ab08a061a54fabd23e648b51cd263aba7a77f8338f` | Block on email gateway / EDR; hunt across endpoints |
| IP | `94[.]102[.]49[.]193` | Block at firewall / proxy |
| URL | `hxxp://94[.]102[.]49[.]193/test5` | Block at web proxy |
| Sender | `support@traveller[.]biz` | Block sender / domain at email gateway |
| Subject | `Congratulations! You're the Lucky Winner of a Holiday Trip` | Hunt for other copies |

### MITRE ATT&CK Mapping
| Technique | ID |
|---|---|
| Phishing: Spearphishing Attachment | T1566.001 |
| User Execution: Malicious File | T1204.002 |
| User Execution: Malicious Link | T1204.001 |

---

## 4. Verdict

**True Positive: Phishing with a malicious PDF.** A prize-themed lure from an unauthenticated sender delivers a PDF whose entire page is an **invisible hyperlink** to a heavily abused IP address. Both the attachment and the embedded IP are confirmed malicious by multiple independent sources.

## 5. Recommended Response

1. **Contain:** block the file hash, IP, URL and sender at the email gateway, firewall and web proxy.
2. **Scope:** search mail logs for the subject, sender or attachment hash, and purge all copies.
3. **Check for interaction:** review proxy/firewall logs for connections to `94[.]102[.]49[.]193` from Emp01 or anyone else.
4. **If the link was opened:** isolate the endpoint, run an EDR/AV scan, reset the user's credentials and review sign-in activity.
5. **Harden:** quarantine mail that fails DMARC, and consider stripping or sandboxing PDF attachments that contain link annotations.

## 6. Lessons Learned

- **Know what each tool checks.** `pdfid` reported nothing dangerous because it doesn't count `/URI`. `pdf-parser` found the link.
- **Zero detections ≠ safe.** The same hash went from 0/61 to 9/64 over time. Always record **when** a reputation check was done.
- **Look up hashes before uploading files.** It avoids leaking potentially sensitive documents to public services.
- **Weigh context, not just scores.** The IP's huge report count reflects scanning activity. The PDF's design is what makes this malicious.
- **Never open suspicious attachments in a normal viewer.** Extract and analyse them statically in an isolated VM.

---

*This case was completed in a training cyber range. All indicators come from the lab scenario and are shared for educational purposes.*
