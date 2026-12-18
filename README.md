# Email Forensics Analyzer

A Python desktop application for defensive email forensics, phishing triage and SOC analyst workflows. It analyzes exported RFC-format `.eml` messages without opening links or executing attachments.

## Features

- **Email summary:** From, To, Cc, Subject, Date, Message-ID, Return-Path, Reply-To, MIME metadata, original file SHA-256 and client hints.
- **Authentication:** displays reported SPF, DKIM, DMARC and ARC headers; optional cryptographic DKIM verification against current DNS and optional independent SPF checks using trusted SMTP transaction inputs.
- **DNS diagnostics:** SPF and DMARC TXT records, signing domain and selector, approximate organizational-domain alignment via an offline Public Suffix List snapshot.
- **Network path:** IPv4/IPv6 extraction, earliest-to-latest claimed Received hops, UTC timestamps, delivery delays and public/private IP classification.
- **Header inspection:** raw headers, repeated headers, security headers and X-headers.
- **IP / domain intelligence:** optional HTTPS geolocation and RDAP registration lookups (modern WHOIS alternative).
- **Phishing indicators:** differing sender/reply domains, suspicious links, mismatched HTML link text, shorteners, risky URI schemes, IP-literal hosts and unusual attachment extensions.
- **Attachment forensics:** transfer-decoded content hashes (SHA-256, SHA-1 and MD5), size, MIME type and filename warnings. Attached messages may be reserialized; their hash basis is labeled.
- **Reputation:** optional VirusTotal SHA-256 report lookups; no sample uploads.
- **Risk score:** transparent, category-capped heuristic score from 0 to 100, not a probability or verdict.
- **Reporting:** JSON (structured evidence and complete Unicode), CSV (spreadsheet formula protection), PDF (printable report).
- **Interface:** dark-themed Tkinter GUI, background worker, progress indicator, and CLI support.

## Workflow

1. Export the original message as an EML from your email client or mail service.
2. Open the application and browse to the message.
3. Leave network checks unchecked for offline analysis, or enable the specific lookups you need.
4. For an independent SPF check, use **SPF inputs** to provide a trusted original SMTP IP, envelope MAIL FROM (`<>` for a null sender), and HELO hostname. Enable DNS.
5. Analyze the message, review the tabs and export the report.

## Example CLI usage

```bash
python email_forensics.py sample_email.eml --output analysis.json
python email_forensics.py sample_email.eml --output analysis.pdf
```

The included sample is synthetic and uses reserved test domains, documentation IP addresses, and inert attachment bytes. Do not click any message links during analysis.

## Privacy and external services

Offline analysis is the default. Network features are independent opt-ins:

- DNS: sends sender/signing domains and SPF-derived names to your configured DNS resolver.
- Geolocation/RDAP: sends public IP addresses to ipwho.is and registration domains to rdap.org and applicable registries.
- VirusTotal: requests existing reports by SHA-256, up to four distinct hashes per analysis. Set the `VT_API_KEY` environment variable to your own key before enabling this feature. Never commit your key to GitHub.

The software does not fetch message URLs, open attachments, render active HTML, or upload attachment contents. Exports can contain sensitive email addresses, headers and links; store and share them accordingly.

## Limitations

- Authentication-Results, Received-SPF, Received, client hints and ARC header claims may be fabricated. They are not trusted automatically.
- DKIM verification uses the original EML bytes and current DNS keys; a modified export, recovered historical key or unavailable DNS can affect outcomes.
- SPF reconstruction requires trustworthy transaction context and current DNS. The DMARC diagnostic is not a full receiver-side DMARC implementation; it checks exact and local public-suffix organizational domain policies and aligned independent pass evidence. ARC is displayed, not cryptographically verified.
- The Public Suffix List uses a bundled snapshot; without the dependency, alignment falls back to exact domain matches.
- Risk scoring is heuristic, non-calibrated, and not a substitute for antivirus, sandboxing, incident response or professional judgment.
- Attachments are not recursively extracted or detonated. Attached EML/multipart hashes may reflect serialization, not original file bytes. Archive contents and encrypted payloads are not inspected.
- External service availability, coverage, rates and terms vary. IP geolocation can identify infrastructure, not individual locations. PDF uses escaped fallback representations for unsupported characters; use JSON for complete text.
- Message size is capped at 30 MiB; the tool displays up to 250 distinct links, verifies up to 10 DKIM signatures, and limits external lookups.

## Source files

- `email_forensics.py` — application and analysis engine.
- `requirements.txt` — Python dependencies (Python 3.10+; Tkinter supplied by the Python/OS distribution).
- `sample_email.eml` — safe synthetic demonstration email.
- `test_email_forensics.py` — automated offline and simulated network tests.

## References

- [RFC 8601 — Authentication-Results](https://datatracker.ietf.org/doc/html/rfc8601)
- [RFC 7208 — SPF](https://datatracker.ietf.org/doc/html/rfc7208)
- [RFC 6376 — DKIM](https://datatracker.ietf.org/doc/html/rfc6376)
- [RFC 7489 — DMARC background](https://datatracker.ietf.org/doc/html/rfc7489)
- [VirusTotal file report API](https://docs.virustotal.com/reference/file-info)
- [IP geolocation API](https://ipwhois.io/documentation)

## Author

Shusanta Bargayary
