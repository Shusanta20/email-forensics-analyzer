"""Email Forensics Analyzer - defensive, offline-first email inspection."""
from __future__ import annotations

import argparse
import csv
import hashlib
import importlib
import ipaddress
import json
import os
import queue
import re
import threading
from collections import OrderedDict
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import datetime, timezone
from email import policy
from email.parser import BytesParser
from email.utils import getaddresses, parsedate_to_datetime
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import urlsplit
from xml.sax.saxutils import escape

APP = "Email Forensics Analyzer"
VERSION = "2.0.0"
MAX_FILE = 30 * 1024 * 1024
MAX_LINKS = 250
MAX_LOOKUPS = 8
MAX_SIGNATURES = 10
TIMEOUT = 5
SECTIONS = (
    "Summary", "Authentication", "Network Path", "All Headers",
    "Security Headers", "X-Headers", "Geo / WHOIS", "Threat Analysis",
    "URLs", "Attachments",
)
AUTH_RESULTS = re.compile(r"\b(spf|dkim|dmarc|arc)\s*=\s*([a-z]+)", re.I)
URL_PATTERN = re.compile(r'https?://[^\s<>"\'\x00-\x1f]+|(?<![\w@])www\.[^\s<>"\'\x00-\x1f]+', re.I)
IP_PATTERN = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])|(?<![\w:])(?:[0-9a-fA-F]*:){2,}[0-9a-fA-F:.]*(?:%[\w.-]+)?")
SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "ow.ly", "cutt.ly", "rb.gy", "rebrand.ly", "buff.ly"}
EXECUTABLES = {".exe", ".msi", ".scr", ".com", ".bat", ".cmd", ".ps1", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".hta", ".lnk", ".reg", ".dll", ".apk", ".jar", ".iso", ".img"}
MACROS = {".docm", ".xlsm", ".pptm", ".xlam", ".dotm", ".xlsb"}
ARCHIVES = {".zip", ".rar", ".7z", ".gz", ".tar", ".bz2", ".cab"}
URGENT = re.compile(r"\b(?:urgent|immediately|final notice|act now|account suspended|verify your account|password expires|payment overdue|gift cards?)\b", re.I)
BIDI = re.compile(r"[\u202a-\u202e\u2066-\u2069]")
PSL = None


def dependency(name):
    try:
        return importlib.import_module(name)
    except ImportError:
        return None


def clean(value):
    """Make control/bidi characters visible without silently altering evidence."""
    return "".join(f"\\u{ord(c):04x}" if (ord(c) < 32 and c not in "\n\t") or
                   127 <= ord(c) <= 159 or BIDI.match(c) else c for c in str(value))


def domain_name(value):
    value = str(value or "").strip().rstrip(".").lower()
    try:
        value = value.encode("idna").decode("ascii")
    except UnicodeError:
        return ""
    if len(value) > 253 or "." not in value:
        return ""
    if not all(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", p) for p in value.split(".")):
        return ""
    try:
        ipaddress.ip_address(value)
        return ""
    except ValueError:
        return value


def org_domain(domain):
    """Use local PSL snapshot only; never download a suffix list during analysis."""
    global PSL
    if not domain:
        return ""
    if PSL is None:
        mod = dependency("tldextract")
        PSL = mod.TLDExtract(suffix_list_urls=(), cache_dir=None, include_psl_private_domains=True) if mod else False
    if PSL:
        extracted = PSL(domain)
        if extracted.domain and extracted.suffix:
            return f"{extracted.domain}.{extracted.suffix}"
    return domain  # conservative fallback, exact match only


def aligned(a, b, strict=False):
    return bool(a and b and (a == b if strict else org_domain(a) == org_domain(b)))


def addresses(values):
    result = []
    for _, addr in getaddresses([str(v) for v in values]):
        if "@" in addr:
            domain = domain_name(addr.rsplit("@", 1)[1])
            if domain:
                result.append((addr, domain))
    return result


def tags(header):
    result = {}
    for part in str(header).split(";"):
        if "=" in part:
            k, v = part.split("=", 1)
            result[k.strip().lower()] = v.strip()
    return result


def ips_in(value):
    text = str(value)
    candidates = re.findall(r"\[([^\]]+)\]", text) + [m.group() for m in IP_PATTERN.finditer(text)]
    found = []
    for candidate in candidates:
        candidate = re.sub(r"^IPv6:", "", candidate.strip(), flags=re.I).split("%", 1)[0]
        try:
            ip = str(ipaddress.ip_address(candidate))
            if ip not in found:
                found.append(ip)
        except ValueError:
            pass
    return found


def public_ip(value):
    obj = ipaddress.ip_address(value)
    return obj.is_global and not (obj.is_multicast or obj.is_reserved)


def parsed_time(value):
    try:
        dt = parsedate_to_datetime(str(value))
        return dt.astimezone(timezone.utc) if dt and dt.tzinfo is not None else None
    except (ValueError, TypeError, OverflowError):
        return None


def fmt_time(dt):
    return dt.isoformat() if dt else "Unknown / no explicit timezone"


def digest(data, algorithm):
    return hashlib.new(algorithm, data, usedforsecurity=False).hexdigest()


def safe_csv(value):
    value = str(value)
    # Prevent spreadsheet formula injection from attacker-controlled text.
    return "'" + value if value.lstrip().startswith(("=", "+", "-", "@")) or value.startswith(("\t", "\r", "\n")) else value


def body_text(part):
    try:
        content = part.get_content()
        if isinstance(content, str):
            return content
    except (LookupError, UnicodeError, ValueError, TypeError):
        pass
    payload = part.get_payload(decode=True) or b""
    return payload.decode("utf-8", errors="replace")


def leaf_parts(msg):
    """Do not interpret attached .eml messages as part of the outer message."""
    if msg.get_content_disposition() == "attachment" or msg.get_filename() or msg.get_content_type() == "message/rfc822":
        yield msg, True
    elif msg.is_multipart():
        for part in msg.iter_parts():
            yield from leaf_parts(part)
    else:
        yield msg, False


class LinkParser(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.links = []
        self.visible = []
        self.anchor = None
        self.anchor_text = []
        self.hidden = 0

    def handle_starttag(self, tag, attrs):
        vals = dict(attrs)
        if tag in ("style", "script"):
            self.hidden += 1
        if tag == "a":
            self.anchor = vals.get("href") or ""
            self.anchor_text = []
        for attr in ("href", "src", "action", "formaction", "poster", "background"):
            target = vals.get(attr)
            if target and (target.lower().startswith(("http://", "https://", "www.", "//")) or attr in ("href", "action", "formaction")):
                if not (tag == "a" and attr == "href"):
                    self.links.append((target, f"HTML {tag}.{attr}", ""))
        if tag == "meta" and str(vals.get("http-equiv")).lower() == "refresh":
            match = re.search(r"url\s*=\s*(.+)", vals.get("content") or "", re.I)
            if match:
                self.links.append((match.group(1).strip(" '\""), "HTML meta refresh", ""))

    def handle_endtag(self, tag):
        if tag in ("script", "style"):
            self.hidden = max(0, self.hidden - 1)
        if tag == "a" and self.anchor is not None:
            if self.anchor:
                self.links.append((self.anchor, "HTML anchor", "".join(self.anchor_text).strip()))
            self.anchor = None
            self.anchor_text = []

    def handle_data(self, data):
        if not self.hidden:
            self.visible.append(data)
            if self.anchor is not None:
                self.anchor_text.append(data)

    def close(self):
        super().close()
        if self.anchor:
            self.links.append((self.anchor, "HTML anchor", "".join(self.anchor_text).strip()))
            self.anchor = None


def url_info(raw, source, label=""):
    original = raw.strip()
    normalized = original
    if normalized.lower().startswith("www."):
        normalized = "https://" + normalized
    elif normalized.startswith("//"):
        normalized = "https:" + normalized
    info = {"url": original, "source": source, "label": label, "host": "", "flags": []}
    flags = info["flags"]
    if BIDI.search(original):
        flags.append("bidirectional control characters")
    try:
        parsed = urlsplit(normalized)
        host = (parsed.hostname or "").rstrip(".").lower()
        info["host"] = host
        if parsed.scheme.lower() in ("javascript", "data", "file", "vbscript"):
            flags.append("potentially unsafe URI scheme")
        if parsed.scheme == "http":
            flags.append("unencrypted HTTP")
        if parsed.username is not None or parsed.password is not None:
            flags.append("userinfo in URL")
        if host:
            try:
                ipaddress.ip_address(host)
                flags.append("IP literal host")
            except ValueError:
                ascii_host = domain_name(host)
                if ascii_host and (any(p.startswith("xn--") for p in ascii_host.split("."))):
                    flags.append("internationalized/punycode hostname; inspect carefully")
                if org_domain(ascii_host) in SHORTENERS:
                    flags.append("URL shortener")
            if parsed.port and parsed.port not in (80, 443):
                flags.append("nonstandard port")
        if label:
            visible = URL_PATTERN.search(label)
            if visible:
                visible_url = visible.group()
                shown = urlsplit(visible_url if "://" in visible_url else "https://" + visible_url)
                shown_host = (shown.hostname or "").lower()
                if shown_host and host and not aligned(domain_name(shown_host), domain_name(host)) and shown_host != host:
                    flags.append("displayed link domain differs from destination")
    except (ValueError, UnicodeError):
        flags.append("malformed URL")
    return info


@dataclass
class Options:
    dns: bool = False
    enrich: bool = False
    vt: bool = False
    smtp_ip: str = ""
    smtp_sender: str = ""
    smtp_helo: str = ""


class Report:
    def __init__(self, source, raw):
        self.source = str(source)
        self.generated = datetime.now(timezone.utc).isoformat()
        self.file_sha256 = digest(raw, "sha256")
        self.file_size = len(raw)
        self.sections = OrderedDict((s, []) for s in SECTIONS)
        self.findings = []
        self.data = {}

    def add(self, section, text="", level="normal"):
        self.sections[section].append({"text": clean(text), "level": level})

    def finding(self, category, points, message):
        self.findings.append({"category": category, "points": points, "message": clean(message)})

    @property
    def score(self):
        caps = {"identity": 25, "links": 35, "attachments": 40, "language": 10, "structure": 10, "reputation": 40}
        totals = {}
        for f in self.findings:
            totals[f["category"]] = totals.get(f["category"], 0) + f["points"]
        return min(100, sum(min(points, caps.get(cat, 20)) for cat, points in totals.items()))

    @property
    def rating(self):
        return "High" if self.score >= 60 else "Elevated" if self.score >= 30 else "Low indicators"

    def as_dict(self):
        return {"schema_version": 1, "app_version": VERSION, "generated_utc": self.generated,
                "source_file": self.source, "file_sha256": self.file_sha256, "file_size": self.file_size,
                "risk": {"score": self.score, "rating": self.rating, "findings": self.findings,
                         "caveat": "Heuristic indicators only, not a probability or malware verdict."},
                "data": self.data, "sections": self.sections}


def read_eml(path):
    with open(path, "rb") as file:
        raw = file.read(MAX_FILE + 1)
    if len(raw) > MAX_FILE:
        raise ValueError("File exceeds the 30 MiB limit.")
    if not raw.strip():
        raise ValueError("The file is empty.")
    return raw


def analyze(path, options=None):
    return analyze_bytes(read_eml(path), str(path), options or Options())


def analyze_bytes(raw, source="<memory>", options=None):
    options = options or Options()
    if not raw.strip() or len(raw) > MAX_FILE:
        raise ValueError("Expected a non-empty EML file up to 30 MiB.")
    msg = BytesParser(policy=policy.default).parsebytes(raw)
    if not list(msg.raw_items()):
        raise ValueError("No recognizable RFC email headers found. Supply an exported .eml message.")
    r = Report(source, raw)
    metadata = {name: [clean(v) for v in msg.get_all(name, [])] for name in (
        "From", "To", "Cc", "Subject", "Date", "Message-ID", "Return-Path", "Sender", "Reply-To",
        "MIME-Version", "Content-Type", "List-Unsubscribe", "List-Unsubscribe-Post")}
    r.data["metadata"] = metadata
    r.data["headers"] = [{"name": name, "value": clean(value)} for name, value in msg.raw_items()]
    r.add("Summary", "Message identity", "heading")
    for name, values in metadata.items():
        r.add("Summary", f"{name}: " + (" | ".join(values) if values else "Not present"))
    r.add("Summary", f"Original EML SHA-256: {r.file_sha256}")
    r.add("Summary", f"Size: {r.file_size:,} bytes")
    client = "Unknown"
    client_evidence = "No recognized client header"
    for h in ("User-Agent", "X-Mailer", "X-MimeOLE"):
        raw_client = str(msg.get(h, ""))
        for token, name in (("outlook", "Microsoft Outlook"), ("thunderbird", "Mozilla Thunderbird"),
                            ("apple mail", "Apple Mail"), ("gmail", "Gmail")):
            if token in raw_client.lower():
                client, client_evidence = name, f"{h}: {raw_client}"
                break
        if client != "Unknown":
            break
    r.add("Summary", f"Client hint (unverified): {client} | {client_evidence}")
    for name, value in msg.raw_items():
        r.add("All Headers", f"{name}: {value}", "code")
        if name.lower().startswith("x-"):
            r.add("X-Headers", f"{name}: {value}", "code")
        if name.lower() in {"authentication-results", "received-spf", "dkim-signature", "arc-seal",
                             "arc-message-signature", "arc-authentication-results", "delivered-to",
                             "received", "return-path", "feedback-id", "list-unsubscribe", "list-unsubscribe-post"}:
            r.add("Security Headers", f"{name}: {value}", "code")
    if not r.sections["X-Headers"]:
        r.add("X-Headers", "No X-headers present.")
    r.add("Security Headers", "ARC and other header values are displayed, not independently ARC-validated.", "note")
    froms = addresses(msg.get_all("From", []))
    returns = addresses(msg.get_all("Return-Path", []))
    replies = addresses(msg.get_all("Reply-To", []))
    from_domain = froms[0][1] if len(froms) == 1 and len(msg.get_all("From", [])) == 1 else ""
    domains = list(dict.fromkeys(d for _, d in froms + returns + replies))
    if not from_domain:
        r.finding("identity", 12, "Missing, duplicate or ambiguous From identity.")
    if from_domain and returns and not aligned(from_domain, returns[0][1]):
        r.finding("identity", 8, f"From {from_domain} differs from Return-Path {returns[0][1]}; legitimate delivery services can differ.")
    if from_domain and any(not aligned(from_domain, d) for _, d in replies):
        r.finding("identity", 12, "Reply-To domain differs from From; verify independently.")
    subject = str(msg.get("Subject", ""))
    if URGENT.search(subject):
        r.finding("language", 8, "Urgency or account/payment-related language in subject.")
    if BIDI.search(subject):
        r.finding("structure", 8, "Subject contains bidirectional control characters.")
    if any("=?" in v for k, v in msg.raw_items() if k.lower() == "subject"):
        r.add("Summary", "Subject uses MIME encoded-word syntax (normal for international text).", "note")
    routing(r, msg)
    for hop in r.data["hops"]:
        for field in ("from", "by"):
            hostname = domain_name(hop[field])
            if hostname and hostname not in domains:
                domains.append(hostname)
    inspect_content(r, msg)
    defects = [type(d).__name__ for part in msg.walk() for d in part.defects]
    if defects:
        r.add("Summary", "MIME/parser defects: " + ", ".join(dict.fromkeys(defects)), "warn")
        r.finding("structure", 5, "Email parser detected a malformed message structure.")
    authenticate(r, msg, raw, from_domain, returns, options)
    enrich(r, domains, options)
    reputation(r, options)
    r.add("Threat Analysis", f"{r.rating.upper()} | {r.score}/100", "heading")
    r.add("Threat Analysis", "Heuristic indicator score only. Category contributions are capped, so raw points may not sum to the final score. Low does not mean safe; high does not establish maliciousness.", "note")
    for f in r.findings:
        r.add("Threat Analysis", f"+{f['points']} [{f['category']}] {f['message']}", "warn")
    if not r.findings:
        r.add("Threat Analysis", "No configured risk indicators found.")
    r.add("Threat Analysis", "No links opened, no attachments executed or extracted to disk, and no samples uploaded.")
    return r


def routing(r, msg):
    r.add("Network Path", "Received headers in claimed chronological order (oldest first)", "heading")
    r.add("Network Path", "Header order and timestamps are not proof of origin. Earlier hops may be forged.", "note")
    hops, known_ips = [], []
    previous = None
    for index, header in enumerate(reversed(msg.get_all("Received", [])), 1):
        value = str(header)
        row = {"hop": index, "raw": clean(value), "ips": ips_in(value)}
        for field in ("from", "by", "with"):
            match = re.search(rf"(?:^|\s){field}\s+([^\s;()]+)", value, re.I)
            row[field] = match.group(1) if match else ""
        dt = parsed_time(value.rsplit(";", 1)[1]) if ";" in value else None
        row["timestamp_utc"] = fmt_time(dt)
        row["delay_seconds"] = (dt - previous).total_seconds() if dt and previous else None
        previous = dt
        hops.append(row)
        known_ips.extend(row["ips"])
        delay = row["delay_seconds"]
        r.add("Network Path", f"Hop {index}: {row['from'] or '?'} → {row['by'] or '?'}", "heading")
        r.add("Network Path", f"Protocol: {row['with'] or 'unknown'} | IPs: {', '.join(row['ips']) or 'none'}")
        r.add("Network Path", f"UTC: {row['timestamp_utc']} | Delay: {delay:g}s" if delay is not None else f"UTC: {row['timestamp_utc']} | Delay: unknown",
              "warn" if delay is not None and delay < 0 else "normal")
        r.add("Network Path", value, "code")
    if not hops:
        r.add("Network Path", "No Received headers found.")
    for name, value in msg.items():
        if name.lower().startswith("x-"):
            known_ips.extend(ips_in(value))
            if name.lower().startswith("x-mailgun-"):
                r.add("Network Path", f"{name}: {value}", "code")
    r.data["hops"] = hops
    r.data["ips"] = list(dict.fromkeys(known_ips))


def inspect_content(r, msg):
    attachments, links, seen = [], [], set()
    for part, attached in leaf_parts(msg):
        if attached:
            name = str(part.get_filename() or "(unnamed attachment)")
            raw = part.get_payload(decode=True)
            basis = "MIME transfer-decoded payload"
            if raw is None:
                raw = part.as_bytes(policy=policy.SMTP)
                basis = "Reserialized MIME part (not original attachment bytes)"
            suffix = Path(name).suffix.lower()
            flags = []
            if suffix in EXECUTABLES:
                flags.append("executable/script or disk-image extension")
                r.finding("attachments", 30, f"Potentially dangerous attachment: {name}")
            if suffix in MACROS:
                flags.append("macro-capable document")
                r.finding("attachments", 18, f"Macro-capable document: {name}")
            if suffix in ARCHIVES:
                flags.append("archive; contents not inspected")
                r.finding("attachments", 8, f"Archive requires further review: {name}")
            if BIDI.search(name) or re.search(r"\.(pdf|docx?|xlsx?|jpg|png|txt)\.(exe|scr|js|vbs|lnk|bat|cmd|ps1)$", name, re.I):
                flags.append("possible disguised filename")
                r.finding("attachments", 20, f"Possible disguised attachment filename: {name}")
            if raw.startswith(b"MZ") and suffix not in {".exe", ".dll", ".scr", ".com"}:
                flags.append("MZ executable signature despite extension")
                r.finding("attachments", 25, f"Executable magic bytes in {name}")
            record = {"filename": clean(name), "content_type": part.get_content_type(), "size": len(raw),
                      "hash_basis": basis, "sha256": digest(raw, "sha256"),
                      "sha1": digest(raw, "sha1"), "md5": digest(raw, "md5"), "flags": flags}
            attachments.append(record)
            continue
        if part.get_content_type() not in ("text/plain", "text/html"):
            continue
        content = body_text(part)
        candidates = []
        if part.get_content_type() == "text/html":
            parser = LinkParser()
            try:
                parser.feed(content)
                parser.close()
                candidates.extend(parser.links)
                content = " ".join(parser.visible)
            except Exception:
                r.add("URLs", "Malformed HTML: extraction may be incomplete.", "warn")
        candidates.extend((m.group().rstrip(".,;!?)"), "Visible text", "") for m in URL_PATTERN.finditer(content))
        for target, source, label in candidates:
            key = (target, source, label)
            if key in seen:
                continue
            seen.add(key)
            if len(links) >= MAX_LINKS:
                continue
            record = url_info(target, source, label)
            links.append(record)
    r.data["attachments"] = attachments
    r.data["urls"] = links
    for a in attachments:
        r.add("Attachments", a["filename"], "heading")
        r.add("Attachments", f"{a['content_type']} | {a['size']:,} bytes | {a['hash_basis']}")
        for algorithm in ("sha256", "sha1", "md5"):
            r.add("Attachments", f"{algorithm.upper()}: {a[algorithm]}", "code")
        for flag in a["flags"]:
            r.add("Attachments", flag, "warn")
    if not attachments:
        r.add("Attachments", "No attached MIME parts or named inline files found.")
    weights = {"displayed link domain differs from destination": 20, "potentially unsafe URI scheme": 25,
               "IP literal host": 15, "userinfo in URL": 15, "URL shortener": 8, "unencrypted HTTP": 5,
               "internationalized/punycode hostname; inspect carefully": 5, "nonstandard port": 5,
               "malformed URL": 5, "bidirectional control characters": 15}
    reported_flags = set()
    for link in links:
        r.add("URLs", f"{link['source']}: {link['url']}", "code")
        if link["label"]:
            r.add("URLs", f"Displayed text: {link['label']}")
        for flag in link["flags"]:
            r.add("URLs", flag, "warn")
            key = (link["url"], flag)
            if key not in reported_flags:
                r.finding("links", weights.get(flag, 5), f"{flag}: {link['url']}")
                reported_flags.add(key)
    if not links:
        r.add("URLs", "No supported links found in plain text or HTML.")
    if len(seen) > MAX_LINKS:
        r.add("URLs", f"Output limited to {MAX_LINKS} distinct link records.", "warn")
    r.add("URLs", "URLs were parsed as text only; no redirects were followed.", "note")


def authenticate(r, msg, raw, from_domain, returns, opts):
    section = "Authentication"
    r.add(section, "Reported authentication (untrusted evidence)", "heading")
    r.add(section, "Authentication-Results and Received-SPF are assertions. Trust requires a known receiving mail server and provenance.", "note")
    reported = []
    for header in msg.get_all("Authentication-Results", []):
        text = str(header)
        results = [{"method": m.lower(), "result": v.lower()} for m, v in AUTH_RESULTS.findall(text)]
        reported.append({"header": clean(text), "results": results})
        r.add(section, text, "code")
        for result in results:
            r.add(section, f"Reported {result['method'].upper()}: {result['result'].upper()}")
    for header in msg.get_all("Received-SPF", []):
        token = re.match(r"\s*([a-z]+)\b", str(header), re.I)
        r.add(section, f"Reported SPF: {token.group(1).upper() if token else 'UNKNOWN'} | {header}")
    if not reported and not msg.get_all("Received-SPF", []):
        r.add(section, "No reported results found.")
    signatures = []
    for sig in msg.get_all("DKIM-Signature", []):
        t = tags(sig)
        d = domain_name(t.get("d"))
        signatures.append({"domain": d, "selector": t.get("s", ""), "algorithm": t.get("a", ""),
                           "body_length_limit": t.get("l"),
                           "alignment_with_from": "exact" if d and d == from_domain else
                           "relaxed candidate" if aligned(d, from_domain) else "none/unknown",
                           "verification": "not checked"})
    r.data["authentication"] = auth = {"reported": reported, "dkim": signatures, "dns_records": {},
                                      "spf": {"result": "not checked"}, "dmarc": {"result": "not evaluated"}}
    r.add(section, "DKIM signatures and independent checks", "heading")
    if not signatures:
        r.add(section, "No DKIM-Signature headers (not proof of phishing).")
    if opts.dns:
        dns = dependency("dns.resolver")
        dkim = dependency("dkim")
        if dns:
            resolver = dns.Resolver()
            resolver.timeout = 3
            resolver.lifetime = TIMEOUT

            def txt(name):
                try:
                    return "ok", [b"".join(item.strings).decode("utf-8", "replace")
                                  for item in resolver.resolve(name, "TXT", lifetime=TIMEOUT)]
                except (dns.NXDOMAIN, dns.NoAnswer):
                    return "absent", []
                except Exception as exc:
                    return f"unavailable ({type(exc).__name__})", []

            targets = list(dict.fromkeys([d for d in [from_domain, returns[0][1] if returns else ""] if d]))
            for d in targets:
                status, records = txt(d)
                spf_records = [v for v in records if re.match(r"^v=spf1(?:\s|$)", v, re.I)]
                auth["dns_records"][d] = {"status": status, "spf": spf_records}
                r.add(section, f"SPF TXT {d}: {status}")
                for record in spf_records:
                    r.add(section, record, "code")
                if status == "ok" and not spf_records:
                    r.add(section, "No SPF policy in TXT response.")
            if from_domain:
                org = org_domain(from_domain)
                for candidate in dict.fromkeys([from_domain, org]):
                    status, records = txt("_dmarc." + candidate)
                    policies = [v for v in records if re.match(r"^v=DMARC1\s*(?:;|$)", v, re.I)]
                    auth["dns_records"]["_dmarc." + candidate] = {"status": status, "dmarc": policies}
                    r.add(section, f"DMARC TXT _dmarc.{candidate}: {status}")
                    for policy_record in policies:
                        r.add(section, policy_record, "code")
                    if policies or status.startswith("unavailable"):
                        break
            for idx, sig in enumerate(signatures[:MAX_SIGNATURES]):
                if not dkim:
                    sig["verification"] = "unavailable: install dkimpy"
                    continue
                dns_errors = []

                def dnsfunc(name, timeout=TIMEOUT):
                    try:
                        answer = resolver.resolve(name.decode("ascii") if isinstance(name, bytes) else name,
                                                  "TXT", lifetime=min(float(timeout), TIMEOUT))
                        records = [b"".join(item.strings) for item in answer]
                        if len(records) != 1:
                            dns_errors.append("ambiguous key response")
                            return None
                        return records[0]
                    except (dns.NXDOMAIN, dns.NoAnswer):
                        dns_errors.append("public key not found")
                        return None
                    except Exception as exc:
                        dns_errors.append(type(exc).__name__)
                        return None
                try:
                    ok = dkim.DKIM(raw).verify(idx=idx, dnsfunc=dnsfunc)
                    sig["verification"] = "pass" if ok else ("indeterminate: " + ", ".join(dns_errors) if dns_errors else "fail (current key/message)")
                except dkim.ValidationError as exc:
                    sig["verification"] = ("fail (body hash mismatch)" if "body hash mismatch" in str(exc).lower()
                                           else "fail (signature validation error)")
                except Exception as exc:
                    sig["verification"] = "indeterminate: " + type(exc).__name__
            for sig in signatures[MAX_SIGNATURES:]:
                sig["verification"] = "not checked (signature limit)"
        else:
            r.add(section, "Live DNS unavailable: install dnspython.", "warn")
    else:
        r.add(section, "Offline mode: no DNS queries or cryptographic verification performed.", "note")
    for i, sig in enumerate(signatures, 1):
        r.add(section, f"DKIM {i}: d={sig['domain'] or '?'}; s={sig['selector'] or '?'}; a={sig['algorithm'] or '?'}")
        r.add(section, f"From alignment: {sig['alignment_with_from']} | verification: {sig['verification']}",
              "good" if sig["verification"] == "pass" else "normal")
        if sig.get("body_length_limit") is not None:
            r.add(section, f"DKIM l= tag ({sig['body_length_limit']}): signature may cover only a body prefix.", "warn")
    if opts.dns and opts.smtp_ip:
        auth["spf"] = check_spf(opts)
        r.add(section, "Independent SPF reconstruction (user-supplied SMTP transaction)", "heading")
        r.add(section, f"Result: {auth['spf']['result']} | {auth['spf'].get('detail', '')}")
    else:
        r.add(section, "Independent SPF requires the original trusted connecting IP, MAIL FROM (or null sender), and HELO. No automatic guess.")
    # Alignment evidence only, not a complete receiver-side DMARC implementation.
    rules = {}
    for key, item in auth["dns_records"].items():
        if key.startswith("_dmarc.") and len(item.get("dmarc", [])) == 1:
            rules = tags(item["dmarc"][0])
            break
    strict_dkim = rules.get("adkim") == "s"
    strict_spf = rules.get("aspf") == "s"
    verified_dkim = [s["domain"] for s in signatures if s["verification"] == "pass" and aligned(s["domain"], from_domain, strict_dkim)]
    spf_domain = auth["spf"].get("identity_domain", "")
    spf_aligned = auth["spf"]["result"] == "pass" and aligned(spf_domain, from_domain, strict_spf)
    auth["dmarc"] = {"result": "aligned independent pass evidence" if verified_dkim or spf_aligned else "no independent aligned pass established",
                     "policy_tags": rules, "aligned_dkim_domains": verified_dkim,
                     "aligned_spf": spf_aligned, "scope": "diagnostic only; not a complete receiver-side DMARC evaluation"}
    r.add(section, "DMARC diagnostic", "heading")
    r.add(section, auth["dmarc"]["result"])
    r.add(section, "Policy discovery checks exact From and local public-suffix organizational domain. Historical DNS, receiver trust and full DMARC policy evaluation are not reproduced.", "note")


def check_spf(opts):
    try:
        ip = str(ipaddress.ip_address(opts.smtp_ip.strip()))
        sender = opts.smtp_sender.strip()
        helo = opts.smtp_helo.strip()
        if not helo or not domain_name(helo):
            raise ValueError("Enter a fully qualified HELO hostname.")
        if sender in ("", "<>"):
            sender = ""
            identity = domain_name(helo)
        else:
            if sender.count("@") != 1 or not addresses([sender]):
                raise ValueError("Enter the SMTP MAIL FROM address or <> for null sender.")
            identity = addresses([sender])[0][1]
        spf = dependency("spf")
        if not spf:
            return {"result": "unavailable", "detail": "Install pyspf and dnspython."}
        # pyspf querytime bounds the whole SPF DNS evaluation.
        result, explanation = spf.check2(i=ip, s=sender, h=helo, timeout=3, querytime=15)
        return {"result": str(result).lower(), "detail": str(explanation), "identity_domain": identity}
    except Exception as exc:
        return {"result": "indeterminate", "detail": f"{type(exc).__name__}: {exc}"}


def http_json(url, headers=None, redirects=False):
    requests = dependency("requests")
    if not requests:
        raise RuntimeError("Install requests to enable HTTP enrichment.")
    # Only our known HTTPS endpoints are called, never URLs from an email.
    kwargs = {"headers": headers or {}, "timeout": (3, TIMEOUT), "allow_redirects": redirects}
    with requests.get(url, **kwargs) as response:
        if not redirects and 300 <= response.status_code < 400:
            raise RuntimeError("Unexpected redirect; not followed")
        response.raise_for_status()
        if urlsplit(response.url).scheme != "https":
            raise RuntimeError("Non-HTTPS result rejected")
        return response.json()


def lookup_geo(ip):
    result = http_json(f"https://ipwho.is/{ip}")
    if not result.get("success"):
        raise RuntimeError(str(result.get("message", "Lookup failed")))
    connection = result.get("connection") or {}
    return {key: result.get(key) for key in ("country", "region", "city", "latitude", "longitude")} | {
        "isp": connection.get("isp"), "asn": connection.get("asn"), "org": connection.get("org")}


def lookup_rdap(domain):
    requests = dependency("requests")
    if not requests:
        raise RuntimeError("Install requests.")
    # rdap.org redirects to the relevant registry. Follow only HTTPS, no credentials.
    url = "https://rdap.org/domain/" + domain
    from urllib.parse import urljoin
    for _ in range(5):
        with requests.get(url, timeout=(3, TIMEOUT), allow_redirects=False,
                          headers={"Accept": "application/rdap+json, application/json"}) as resp:
            if 300 <= resp.status_code < 400:
                url = urljoin(url, resp.headers.get("Location", ""))
                parsed = urlsplit(url)
                if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password:
                    raise RuntimeError("Unsafe RDAP redirect rejected")
                continue
            resp.raise_for_status()
            obj = resp.json()
            break
    else:
        raise RuntimeError("Too many RDAP redirects.")
    registrar = []
    for e in obj.get("entities", []):
        if "registrar" in e.get("roles", []):
            vcard = e.get("vcardArray", [])
            if len(vcard) > 1:
                registrar.extend(str(v[3]) for v in vcard[1] if len(v) > 3 and v[0] == "fn")
            if not registrar:
                registrar.append(str(e.get("handle", "Unknown")))
    return {"registrar": registrar, "status": obj.get("status", []),
            "events": [{"action": e.get("eventAction"), "date": e.get("eventDate")} for e in obj.get("events", [])],
            "nameservers": [x.get("ldhName") for x in obj.get("nameservers", [])]}


def enrich(r, domains, opts):
    section = "Geo / WHOIS"
    ips = r.data["ips"]
    r.add(section, "Header IP classification", "heading")
    for ip in ips:
        r.add(section, f"{ip} | {'public' if public_ip(ip) else 'non-public / reserved (not queried)'}")
    if not ips:
        r.add(section, "No valid IPv4 or IPv6 addresses extracted.")
    r.add(section, "Candidate domains: " + (", ".join(domains) or "none"))
    r.add(section, "Location is an approximate network/server location, not a person's location. RDAP is the modern registration-data lookup.", "note")
    r.data["enrichment"] = []
    if not opts.enrich:
        r.add(section, "Offline: no external geolocation or registration queries.")
        return
    jobs = [("IP", ip, lookup_geo) for ip in ips if public_ip(ip)][:MAX_LOOKUPS]
    jobs += [("RDAP", d, lookup_rdap) for d in list(dict.fromkeys(org_domain(d) for d in domains))[:MAX_LOOKUPS]]
    r.add(section, f"HTTPS enrichment, capped at {MAX_LOOKUPS} public IPs and {MAX_LOOKUPS} registration domains.")
    if not jobs:
        return
    with ThreadPoolExecutor(max_workers=4) as pool:
        futures = [(kind, value, pool.submit(func, value)) for kind, value, func in jobs]
        for kind, value, future in futures:
            try:
                result = future.result()
                r.data["enrichment"].append({"type": kind, "target": value, "result": result})
                r.add(section, f"{kind}: {value}", "heading")
                r.add(section, json.dumps(result, ensure_ascii=False, indent=2), "code")
            except Exception as exc:
                r.data["enrichment"].append({"type": kind, "target": value, "error": type(exc).__name__})
                r.add(section, f"{kind} {value}: unavailable ({type(exc).__name__})", "warn")


def reputation(r, opts):
    r.data["virustotal"] = []
    if not opts.vt:
        r.add("Attachments", "VirusTotal hash reputation: disabled (no hashes sent).", "note")
        return
    key = os.environ.get("VT_API_KEY", "").strip()
    if not key:
        r.add("Attachments", "VirusTotal enabled but VT_API_KEY is not set.", "warn")
        return
    hashes = list(dict.fromkeys(a["sha256"] for a in r.data["attachments"] if a["hash_basis"] == "MIME transfer-decoded payload"))
    r.add("Attachments", "VirusTotal: SHA-256 lookup only; no file uploads; max 4 hashes per analysis.", "note")
    for sha in hashes[:4]:
        try:
            obj = http_json("https://www.virustotal.com/api/v3/files/" + sha, {"x-apikey": key})
            attrs = obj["data"]["attributes"]
            stats = attrs.get("last_analysis_stats", {})
            result = {"sha256": sha, "stats": stats, "last_analysis_date": attrs.get("last_analysis_date")}
            r.data["virustotal"].append(result)
            count = int(stats.get("malicious", 0))
            r.add("Attachments", f"VT {sha}: malicious={count}, suspicious={stats.get('suspicious', 0)} (historical engine results)")
            if count:
                r.finding("reputation", 35, f"VirusTotal reports {count} malicious detections for hash {sha}. Verify context.")
        except Exception as exc:
            response = getattr(exc, "response", None)
            status = getattr(response, "status_code", None)
            message = "not found (unknown reputation)" if status == 404 else "rate limited" if status == 429 else "unavailable"
            r.data["virustotal"].append({"sha256": sha, "status": message})
            r.add("Attachments", f"VT {sha}: {message}", "warn")
            if status == 429:
                break


def export_report(report, path, fmt):
    if fmt == "json":
        Path(path).write_text(json.dumps(report.as_dict(), indent=2, ensure_ascii=True), encoding="utf-8")
    elif fmt == "csv":
        with open(path, "w", encoding="utf-8-sig", newline="") as file:
            writer = csv.writer(file)
            writer.writerow(["Section", "Level", "Content"])
            writer.writerow(["Metadata", "normal", safe_csv(report.source)])
            writer.writerow(["Metadata", "normal", f"SHA-256: {report.file_sha256}"])
            writer.writerow(["Risk", "normal", f"{report.rating} ({report.score}/100) - heuristic only"])
            for section, rows in report.sections.items():
                for row in rows:
                    writer.writerow([section, row["level"], safe_csv(row["text"])])
    elif fmt == "pdf":
        from reportlab.lib import colors
        from reportlab.lib.pagesizes import A4
        from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
        from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer
        styles = getSampleStyleSheet()
        normal = ParagraphStyle("Evidence", parent=styles["BodyText"], fontSize=9, leading=13,
                                splitLongWords=True, spaceAfter=4)
        heading = ParagraphStyle("ReportHeading", parent=styles["Heading2"], textColor=colors.HexColor("#164e63"))
        doc = SimpleDocTemplate(str(path), pagesize=A4, title=f"{APP} report", topMargin=45, bottomMargin=45)
        story = [Paragraph("Email Forensics Report", styles["Title"])]
        def append(value, style=normal):
            # Escape all email-provided XML/HTML metacharacters.
            for line in clean(value).splitlines() or [""]:
                # PDF's built-in fonts cannot represent every script; JSON preserves full Unicode.
                line = line.encode("cp1252", "backslashreplace").decode("cp1252")
                story.append(Paragraph(escape(line), style))
        append(f"Generated (UTC): {report.generated}")
        append(f"Source: {report.source}")
        append(f"SHA-256: {report.file_sha256}")
        append(f"Risk indicators: {report.rating} ({report.score}/100); heuristic only.")
        story.append(Spacer(1, 10))
        for section, rows in report.sections.items():
            append(section, heading)
            for row in rows:
                append(row["text"])
            story.append(Spacer(1, 8))
        def footer(canvas, doc):
            canvas.setFont("Helvetica", 8)
            canvas.setFillColor(colors.grey)
            canvas.drawString(36, 25, APP)
            canvas.drawRightString(A4[0] - 36, 25, f"Page {doc.page}")
        doc.build(story, onFirstPage=footer, onLaterPages=footer)
    else:
        raise ValueError("Unsupported export format")


def launch_gui():
    import tkinter as tk
    from tkinter import ttk, filedialog, messagebox, scrolledtext

    class ProfessionalEmailAnalyzer:
        BG, PANEL, FG, MUTED, ACCENT = "#101722", "#172231", "#e1e8f2", "#9caec5", "#61d7c7"

        def __init__(self, root):
            self.root = root
            self.report = None
            self.busy = False
            self.messages = queue.Queue()
            self.path = tk.StringVar()
            self.status = tk.StringVar(value="Ready • Offline mode by default")
            self.score = tk.StringVar(value="—")
            self.rating = tk.StringVar(value="No message analyzed")
            self.dns = tk.BooleanVar()
            self.enrich = tk.BooleanVar()
            self.vt = tk.BooleanVar()
            self.smtp_ip = tk.StringVar()
            self.smtp_sender = tk.StringVar()
            self.smtp_helo = tk.StringVar()
            self.widgets = {}
            root.title(f"{APP}  |  v{VERSION}")
            root.geometry("1180x800")
            root.minsize(920, 640)
            root.configure(bg=self.BG)
            style = ttk.Style(root)
            style.theme_use("clam")
            style.configure(".", background=self.BG, foreground=self.FG, font=("Segoe UI", 10))
            style.configure("TFrame", background=self.BG)
            style.configure("TLabel", background=self.BG, foreground=self.FG)
            style.configure("Muted.TLabel", foreground=self.MUTED)
            style.configure("Title.TLabel", font=("Segoe UI", 21, "bold"), foreground=self.FG)
            style.configure("Risk.TLabel", font=("Segoe UI", 25, "bold"), foreground=self.ACCENT)
            style.configure("TEntry", fieldbackground=self.PANEL, foreground=self.FG, insertcolor=self.FG, padding=7)
            style.configure("TButton", background=self.PANEL, foreground=self.FG, borderwidth=0, padding=(12, 7))
            style.map("TButton", background=[("active", "#263a4f"), ("disabled", "#253041")], foreground=[("disabled", self.MUTED)])
            style.configure("Accent.TButton", background=self.ACCENT, foreground=self.BG, font=("Segoe UI", 10, "bold"))
            style.map("Accent.TButton", background=[("active", "#90ebdf"), ("disabled", "#304d50")])
            style.configure("TCheckbutton", background=self.BG, foreground=self.FG)
            style.map("TCheckbutton", background=[("active", self.BG)])
            style.configure("TNotebook", background=self.BG, borderwidth=0)
            style.configure("TNotebook.Tab", background=self.PANEL, foreground=self.MUTED, padding=(9, 8))
            style.map("TNotebook.Tab", background=[("selected", "#263a4f")], foreground=[("selected", self.ACCENT)])
            main = ttk.Frame(root, padding=16)
            main.pack(fill="both", expand=True)
            top = ttk.Frame(main)
            top.pack(fill="x")
            left = ttk.Frame(top)
            left.pack(side="left", fill="x", expand=True)
            ttk.Label(left, text=APP, style="Title.TLabel").pack(anchor="w")
            ttk.Label(left, text="Inspect message identity, transport, authentication and phishing indicators", style="Muted.TLabel").pack(anchor="w", pady=(2, 10))
            risk = ttk.Frame(top)
            risk.pack(side="right")
            ttk.Label(risk, textvariable=self.score, style="Risk.TLabel").pack(anchor="e")
            ttk.Label(risk, textvariable=self.rating, style="Muted.TLabel").pack(anchor="e")

            controls = ttk.Frame(main)
            controls.pack(fill="x", pady=(6, 8))
            self.entry = ttk.Entry(controls, textvariable=self.path)
            self.entry.pack(side="left", fill="x", expand=True, padx=(0, 8))
            self.browse = ttk.Button(controls, text="Browse EML", command=self.select)
            self.browse.pack(side="left", padx=(0, 7))
            self.run_button = ttk.Button(controls, text="Analyze", style="Accent.TButton", command=self.start)
            self.run_button.pack(side="left")
            options = ttk.Frame(main)
            options.pack(fill="x", pady=4)
            self.checks = []
            for name, var in (("Live DNS / DKIM / SPF", self.dns), ("IP geolocation / RDAP", self.enrich),
                              ("VirusTotal hash lookup", self.vt)):
                button = ttk.Checkbutton(options, text=name, variable=var)
                button.pack(side="left", padx=(0, 18))
                self.checks.append(button)
            ttk.Button(options, text="SPF inputs…", command=self.spf_dialog).pack(side="right")
            ttk.Label(main, text="Optional network checks disclose DNS names, public IPs, registration domains or attachment hashes to external services.",
                      style="Muted.TLabel", wraplength=1080).pack(anchor="w", pady=(0, 8))
            self.progress = ttk.Progressbar(main, mode="indeterminate")
            self.progress.pack(fill="x", pady=(0, 8))
            self.notebook = ttk.Notebook(main)
            self.notebook.pack(fill="both", expand=True)
            for section in SECTIONS:
                frame = ttk.Frame(self.notebook)
                self.notebook.add(frame, text=section)
                widget = scrolledtext.ScrolledText(frame, wrap="word", font=("Consolas", 10), bg=self.PANEL,
                    fg=self.FG, insertbackground=self.FG, selectbackground="#30516b", padx=12, pady=12,
                    relief="flat", highlightthickness=0, state="disabled")
                widget.pack(fill="both", expand=True)
                for tag, color in (("heading", self.ACCENT), ("note", self.MUTED), ("warn", "#f5bd70"), ("good", "#79df9a"), ("code", "#c4d5eb")):
                    widget.tag_configure(tag, foreground=color, font=("Consolas", 10, "bold" if tag == "heading" else "normal"))
                self.widgets[section] = widget
            bottom = ttk.Frame(main)
            bottom.pack(fill="x", pady=(8, 0))
            ttk.Label(bottom, textvariable=self.status, style="Muted.TLabel", wraplength=720).pack(side="left", fill="x", expand=True)
            self.exports = []
            for fmt in ("pdf", "csv", "json"):
                button = ttk.Button(bottom, text=f"Export {fmt.upper()}", command=lambda f=fmt: self.save(f), state="disabled")
                button.pack(side="right", padx=(7, 0))
                self.exports.append(button)
            root.after(100, self.poll)

        def select(self):
            name = filedialog.askopenfilename(filetypes=[("Email message", "*.eml"), ("All files", "*.*")])
            if name:
                self.path.set(name)
                self.status.set(f"Selected: {Path(name).name}")

        def spf_dialog(self):
            if self.busy:
                return
            win = tk.Toplevel(self.root)
            win.title("Original SMTP transaction")
            win.configure(bg=self.BG)
            win.transient(self.root)
            win.grab_set()
            content = ttk.Frame(win, padding=16)
            content.pack(fill="both", expand=True)
            ttk.Label(content, text="Enter trusted connection details only, not guesses from arbitrary headers.",
                      wraplength=440).pack(anchor="w", pady=(0, 10))
            variables = [tk.StringVar(value=v.get()) for v in (self.smtp_ip, self.smtp_sender, self.smtp_helo)]
            for label, variable in zip(("Connecting client IP", "Envelope MAIL FROM (<> if null)", "HELO/EHLO hostname"), variables):
                ttk.Label(content, text=label).pack(anchor="w")
                ttk.Entry(content, textvariable=variable, width=48).pack(fill="x", pady=(2, 8))
            def save():
                for target, variable in zip((self.smtp_ip, self.smtp_sender, self.smtp_helo), variables):
                    target.set(variable.get().strip())
                win.destroy()
            ttk.Button(content, text="Apply", command=save, style="Accent.TButton").pack(anchor="e")

        def start(self):
            if self.busy:
                return
            path = self.path.get().strip().strip('"')
            if not path or not Path(path).is_file():
                messagebox.showerror(APP, "Select an existing EML file first.")
                return
            opts = Options(self.dns.get(), self.enrich.get(), self.vt.get(), self.smtp_ip.get(),
                           self.smtp_sender.get(), self.smtp_helo.get())
            if opts.dns or opts.enrich or opts.vt:
                if not messagebox.askyesno("External lookups", "Selected network checks will send relevant DNS names, public IPs, registration domains or SHA-256 hashes to external services. Continue?"):
                    return
            self.busy = True
            self.report = None
            self.score.set("…")
            self.rating.set("Analyzing evidence")
            for widget in self.widgets.values():
                widget.configure(state="normal")
                widget.delete("1.0", "end")
                widget.configure(state="disabled")
            for widget in [self.run_button, self.browse, self.entry, *self.exports, *self.checks]:
                widget.configure(state="disabled")
            self.status.set("Analyzing… network checks may take longer.")
            self.progress.start(12)
            def worker():
                try:
                    self.messages.put(("ok", analyze(path, opts)))
                except Exception as exc:
                    self.messages.put(("error", f"{type(exc).__name__}: {exc}"))
            threading.Thread(target=worker, daemon=True).start()

        def poll(self):
            try:
                state, value = self.messages.get_nowait()
            except queue.Empty:
                self.root.after(100, self.poll)
                return
            self.progress.stop()
            self.busy = False
            for widget in [self.run_button, self.browse, self.entry, *self.checks]:
                widget.configure(state="normal")
            if state == "ok":
                self.report = value
                for section, entries in value.sections.items():
                    widget = self.widgets[section]
                    widget.configure(state="normal")
                    for entry in entries:
                        widget.insert("end", entry["text"] + "\n", entry["level"])
                    widget.configure(state="disabled")
                self.score.set(f"{value.score}/100")
                self.rating.set(value.rating + " • Heuristic")
                self.status.set(f"Complete: {Path(value.source).name} | {len(value.data['urls'])} links | {len(value.data['attachments'])} attachments")
                for button in self.exports:
                    button.configure(state="normal")
                self.notebook.select(0)
            else:
                self.status.set("Analysis failed.")
                self.score.set("—")
                self.rating.set("No result")
                messagebox.showerror(APP, value)
            self.root.after(100, self.poll)

        def save(self, fmt):
            if not self.report:
                return
            target = filedialog.asksaveasfilename(defaultextension="." + fmt,
                       initialfile=Path(self.report.source).stem + "_analysis." + fmt,
                       filetypes=[(fmt.upper() + " report", "*." + fmt)])
            if not target:
                return
            try:
                export_report(self.report, target, fmt)
                self.status.set(f"Exported: {target}")
            except Exception as exc:
                messagebox.showerror(APP, f"Export failed: {exc}")

    root = tk.Tk()
    ProfessionalEmailAnalyzer(root)
    root.mainloop()


def main():
    parser = argparse.ArgumentParser(description=f"{APP} | Offline-first GUI and CLI")
    parser.add_argument("eml", nargs="?", help="Analyze an EML from the command line; omit to launch GUI")
    parser.add_argument("--dns", action="store_true", help="Opt into DNS and DKIM verification")
    parser.add_argument("--enrich", action="store_true", help="Opt into external IP and RDAP services")
    parser.add_argument("--virustotal", action="store_true", help="Opt into SHA-256 reputation queries (VT_API_KEY)")
    parser.add_argument("--smtp-ip", default="", help="Trusted original connecting SMTP IP")
    parser.add_argument("--smtp-sender", default="", help="Trusted SMTP MAIL FROM, <> for null sender")
    parser.add_argument("--smtp-helo", default="", help="Trusted original HELO hostname")
    parser.add_argument("--output", help="Optional JSON, CSV or PDF path")
    args = parser.parse_args()
    if not args.eml:
        if any((args.dns, args.enrich, args.virustotal, args.smtp_ip, args.output)):
            parser.error("CLI options require an EML file.")
        launch_gui()
        return
    try:
        report = analyze(args.eml, Options(args.dns, args.enrich, args.virustotal, args.smtp_ip, args.smtp_sender, args.smtp_helo))
        print(f"{report.rating}: {report.score}/100 (heuristic only)")
        for finding in report.findings:
            print(f"+{finding['points']}: {finding['message']}")
        if args.output:
            export_report(report, args.output, Path(args.output).suffix.lower().lstrip("."))
            print(f"Saved: {args.output}")
    except Exception as exc:
        parser.exit(1, f"Analysis failed: {exc}\n")


if __name__ == "__main__":
    main()
