import http.server
import io
import json
import os
import ssl
import threading
import unittest
from contextlib import redirect_stdout
from datetime import datetime, timedelta, timezone
from pathlib import Path

from tlsdoctor.certs import CertInfo, parse_pem
from tlsdoctor.cli import main, split_target
from tlsdoctor.probe import analyse_chain, classify, diagnose

FIX = Path(__file__).parent / "fixtures"
CERT = str(FIX / "server.pem")
KEY = str(FIX / "server.key")


class _Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"ok")

    def log_message(self, *args):
        pass


def start_tls_server():
    srv = http.server.HTTPServer(("127.0.0.1", 0), _Handler)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(CERT, KEY)
    srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


def start_plain_server():
    srv = http.server.HTTPServer(("127.0.0.1", 0), _Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


def fake_cert(cn, issuer_cn, days=30, org="Test", issuer_org="Test"):
    now = datetime.now(timezone.utc)
    return CertInfo(
        sha256=f"{cn}-{issuer_cn}".encode().hex()[:64].ljust(64, "0"),
        cn=cn, org=org, issuer_cn=issuer_cn, issuer_org=issuer_org,
        not_before=now - timedelta(days=1), not_after=now + timedelta(days=days), der=b"",
    )


class ClassifyTests(unittest.TestCase):
    def test_error_strings(self):
        cases = {
            "unable to get local issuer certificate": "missing-issuer",
            "self-signed certificate in certificate chain": "self-signed",
            "certificate has expired": "expired",
            "Hostname mismatch, certificate is not valid for 'x'": "hostname",
            "wrong version number": "protocol",
            "certificate verify failed: something else": "untrusted",
        }
        for text, expected in cases.items():
            self.assertEqual(classify(text), expected, text)


class ChainTests(unittest.TestCase):
    def test_clean_chain(self):
        leaf = fake_cert("api.example.com", "Intermediate CA")
        mid = fake_cert("Intermediate CA", "Root CA")
        root = fake_cert("Root CA", "Root CA")
        links = analyse_chain([leaf, mid, root], {root.sha256: "system"})
        self.assertEqual([l.problem for l in links], ["", "", ""])
        self.assertTrue(links[-1].in_store)
        self.assertFalse(links[0].in_store)

    def test_out_of_order_chain_is_flagged(self):
        leaf = fake_cert("api.example.com", "Some Other CA")
        mid = fake_cert("Intermediate CA", "Root CA")
        links = analyse_chain([leaf, mid], {})
        self.assertIn("out of order", links[0].problem)

    def test_expired_certificate_is_flagged(self):
        expired = fake_cert("old.example.com", "Root CA", days=-2)
        links = analyse_chain([expired], {})
        self.assertIn("expired", links[0].problem)


class LiveTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tls = start_tls_server()
        cls.port = cls.tls.server_address[1]

    @classmethod
    def tearDownClass(cls):
        cls.tls.shutdown()

    def test_self_signed_server_is_diagnosed(self):
        d = diagnose("127.0.0.1", self.port, timeout=5)
        self.assertEqual(d.verdict, "untrusted-root")
        self.assertTrue(d.chain)
        self.assertTrue(d.chain[-1].cert.self_signed)
        self.assertFalse(d.chain[-1].in_store)

    def test_system_store_rejects_and_extra_ca_accepts(self):
        d = diagnose("127.0.0.1", self.port, timeout=5, extra_ca=CERT)
        names = {a.name: a for a in d.attempts}
        self.assertFalse(names["system"].ok)
        self.assertTrue(names["extra-ca"].ok)
        self.assertEqual(d.verdict, "extra-ca-only")

    def test_json_shape(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            code = main([f"127.0.0.1:{self.port}", "--json", "--timeout", "5"])
        payload = json.loads(buf.getvalue())
        self.assertEqual(code, 1)
        self.assertEqual(payload["tool"], "tlsdoctor")
        self.assertEqual(payload["verdict"], "untrusted-root")
        self.assertIsInstance(payload["chain"], list)
        self.assertTrue(payload["chain"][0]["self_signed"])

    def test_render_shows_chain_before_fix(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            main([f"127.0.0.1:{self.port}", "--timeout", "5"])
        out = buf.getvalue()
        self.assertIn("VERDICT", out)
        self.assertIn("CHAIN", out)
        self.assertIn("STORES TRIED", out)
        self.assertLess(out.index("VERDICT"), out.index("CHAIN"))
        self.assertLess(out.index("CHAIN"), out.index("STORES TRIED"))
        self.assertIn("not a trusted root", out)


class PlainPortTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.plain = start_plain_server()
        cls.port = cls.plain.server_address[1]

    @classmethod
    def tearDownClass(cls):
        cls.plain.shutdown()

    def test_plain_http_port_is_not_tls(self):
        d = diagnose("127.0.0.1", self.port, timeout=5)
        self.assertIn(d.verdict, ("protocol", "unreachable", "untrusted"))


class TargetTests(unittest.TestCase):
    def test_split(self):
        self.assertEqual(split_target("example.com"), ("example.com", 443))
        self.assertEqual(split_target("example.com:8443"), ("example.com", 8443))
        self.assertEqual(split_target("[::1]:8443"), ("::1", 8443))


class FixtureTests(unittest.TestCase):
    def test_fixture_certificate_parses(self):
        certs = parse_pem(Path(CERT).read_bytes())
        self.assertEqual(len(certs), 1)
        self.assertEqual(certs[0].cn, "localhost")
        self.assertTrue(certs[0].self_signed)


class ExitCodeTests(unittest.TestCase):
    def test_bad_flag_exits_three(self):
        import contextlib
        import io
        with self.assertRaises(SystemExit) as caught:
            with contextlib.redirect_stderr(io.StringIO()):
                main(["--nonsense-flag"])
        self.assertEqual(caught.exception.code, 3)


if __name__ == "__main__":
    unittest.main()
