import csv
import base64
import hashlib
import json
import tempfile
import unittest
from email.message import EmailMessage
from email import policy
from pathlib import Path
from unittest.mock import patch, MagicMock

import email_forensics as ef


def sample():
    msg = EmailMessage(policy=policy.SMTP)
    msg["From"] = "Test Sender <notice@example.com>"
    msg["To"] = "Analyst <analyst@example.net>"
    msg["Reply-To"] = "reply@example.org"
    msg["Return-Path"] = "<bounce@example.org>"
    msg["Subject"] = "Urgent account review (synthetic sample)"
    msg["Date"] = "Fri, 18 Dec 2026 10:00:00 +0000"
    msg["Message-ID"] = "<synthetic@example.com>"
    msg["Received"] = "from relay.example.net ([2001:db8::10]) by inbox.example.net with ESMTPS; Fri, 18 Dec 2026 10:00:20 +0000"
    msg["Received"] = "from origin.example.com ([192.0.2.10]) by relay.example.net with ESMTP; Fri, 18 Dec 2026 10:00:00 +0000"
    msg["Received-SPF"] = "softfail (not a pass)"
    msg["Authentication-Results"] = "inbox.example.net; spf=softfail; dkim=none; dmarc=temperror"
    msg["X-Mailer"] = "Thunderbird"
    msg.set_content("Synthetic example. Visit http://192.0.2.10/review (not a real service).")
    msg.add_alternative('<html><body><a href="https://example.org/review">https://example.com/review</a></body></html>', subtype="html")
    msg.add_attachment(b"Harmless synthetic attachment.\n", maintype="application", subtype="octet-stream", filename="example.txt")
    return msg.as_bytes()


class AnalyzerTests(unittest.TestCase):
    def test_offline_no_network(self):
        with patch.object(ef, "http_json", side_effect=AssertionError("network")), patch.object(ef, "lookup_rdap", side_effect=AssertionError("network")):
            report = ef.analyze_bytes(sample())
        self.assertEqual(report.data["hops"][1]["delay_seconds"], 20)
        self.assertIn("2001:db8::10", report.data["ips"])
        self.assertIn("192.0.2.10", report.data["ips"])
        self.assertFalse(ef.public_ip("192.0.2.10"))
        self.assertEqual(report.data["authentication"]["spf"]["result"], "not checked")
        outcomes = report.data["authentication"]["reported"][0]["results"]
        self.assertIn({"method": "dmarc", "result": "temperror"}, outcomes)
        self.assertTrue(any("displayed link domain differs" in f["message"] for f in report.findings))
        self.assertTrue(any("Return-Path" in f["message"] for f in report.findings))
        self.assertEqual(report.data["attachments"][0]["sha256"], hashlib.sha256(b"Harmless synthetic attachment.\n").hexdigest())
        self.assertGreater(report.score, 0)
        self.assertLessEqual(report.score, 100)

    def test_exports(self):
        msg = sample().replace(b"Urgent account review", b"=SUM(1,2) & <test>")
        report = ef.analyze_bytes(msg)
        with tempfile.TemporaryDirectory() as tmp:
            for fmt in ["json", "csv", "pdf"]:
                path = Path(tmp) / ("report." + fmt)
                ef.export_report(report, path, fmt)
                self.assertGreater(path.stat().st_size, 0)
                if fmt == "json":
                    self.assertEqual(json.loads(path.read_text())["file_sha256"], report.file_sha256)
                elif fmt == "csv":
                    with path.open(encoding="utf-8-sig") as file:
                        self.assertEqual(next(csv.reader(file)), ["Section", "Level", "Content"])
                else:
                    self.assertTrue(path.read_bytes().startswith(b"%PDF"))
        self.assertEqual(ef.safe_csv("  =1+1"), "'  =1+1")

    def test_edge_cases(self):
        self.assertEqual(ef.ips_in("[IPv6:2001:db8::1] 10.0.0.1 999.3.2.1"), ["2001:db8::1", "10.0.0.1"])
        self.assertIn("IP literal host", ef.url_info("https://[2001:db8::1]/", "text")["flags"])
        self.assertIn("userinfo in URL", ef.url_info("https://example.com@example.net/", "text")["flags"])
        self.assertIn("potentially unsafe URI scheme", ef.url_info("javascript:void(0)", "text")["flags"])
        self.assertIn("malformed URL", ef.url_info("https://[bad", "text")["flags"])
        self.assertFalse(ef.aligned("example.com", "example.com.evil.net"))
        with self.assertRaises(ValueError):
            ef.analyze_bytes(b"")
        with self.assertRaises(ValueError):
            ef.analyze_bytes(b"not an EML")

    def test_risky_attachment(self):
        message = EmailMessage()
        message["From"] = "a@example.com"
        message["Subject"] = "Test"
        message.set_content("Hello")
        message.add_attachment(b"MZ harmless test", maintype="application", subtype="octet-stream", filename="invoice.pdf.exe")
        report = ef.analyze_bytes(message.as_bytes())
        self.assertTrue(any("disguised" in f["message"] for f in report.findings))
        self.assertGreaterEqual(report.score, 30)

    def test_real_dkim_crypto_mocked_dns(self):
        import dkim
        import dns.resolver
        from nacl.signing import SigningKey
        key = SigningKey.generate()
        raw = (b"From: Alice <alice@example.com>\r\nTo: Bob <bob@example.net>\r\n"
               b"Subject: signed message\r\n\r\nHello world.\r\n")
        signed = dkim.sign(raw, b"test", b"example.com", base64.b64encode(key.encode()),
                           signature_algorithm=b"ed25519-sha256") + raw
        key_record = b"v=DKIM1; k=ed25519; p=" + base64.b64encode(key.verify_key.encode())
        def answer(name, *args, **kwargs):
            records = {"test._domainkey.example.com": key_record,
                       "_dmarc.example.com": b"v=DMARC1; p=reject",
                       "example.com": b"v=spf1 -all"}
            name = str(name).rstrip(".")
            if name not in records:
                raise dns.resolver.NXDOMAIN
            item = MagicMock()
            item.strings = [records[name]]
            return [item]
        with patch.object(dns.resolver.Resolver, "resolve", side_effect=answer):
            good = ef.analyze_bytes(signed, options=ef.Options(dns=True))
            bad = ef.analyze_bytes(signed.replace(b"Hello world.", b"Modified body."), options=ef.Options(dns=True))
        self.assertEqual(good.data["authentication"]["dkim"][0]["verification"], "pass")
        self.assertTrue(bad.data["authentication"]["dkim"][0]["verification"].startswith("fail"))
        self.assertEqual(good.data["authentication"]["dmarc"]["result"], "aligned independent pass evidence")
        self.assertEqual(bad.data["authentication"]["dmarc"]["result"], "no independent aligned pass established")

    def test_simulated_spf(self):
        fake = MagicMock()
        fake.check2.return_value = ("pass", "test")
        with patch.object(ef, "dependency", return_value=fake):
            result = ef.check_spf(ef.Options(smtp_ip="192.0.2.1", smtp_sender="a@example.com", smtp_helo="mx.example.com"))
        self.assertEqual(result["result"], "pass")
        self.assertEqual(result["identity_domain"], "example.com")
        fake.check2.assert_called_once()

    def test_simulated_reputation(self):
        with patch.dict("os.environ", {"VT_API_KEY": "test-only"}), patch.object(ef, "http_json", return_value={"data": {"attributes": {"last_analysis_stats": {"malicious": 3}}}}) as lookup:
            report = ef.analyze_bytes(sample(), options=ef.Options(vt=True))
        self.assertEqual(report.data["virustotal"][0]["stats"]["malicious"], 3)
        self.assertTrue(any(f["category"] == "reputation" for f in report.findings))
        self.assertIn("/api/v3/files/", lookup.call_args.args[0])

    def test_bogus_auth_headers_not_trusted(self):
        raw = b"From: sender@example.com\r\nAuthentication-Results: forged.example; spf=pass; dkim=pass; dmarc=pass\r\n\r\nHello"
        report = ef.analyze_bytes(raw)
        self.assertEqual(report.data["authentication"]["dmarc"]["result"], "no independent aligned pass established")

    def test_private_ips_not_sent(self):
        with patch.object(ef, "lookup_geo") as geo, patch.object(ef, "lookup_rdap", return_value={}):
            ef.analyze_bytes(sample(), options=ef.Options(enrich=True))
            geo.assert_not_called()


if __name__ == "__main__":
    unittest.main()
