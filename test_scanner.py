import asyncio
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import net_scanner as ns


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Set-Cookie", "session=abc")
        self.end_headers()
        self.wfile.write(b"ok")

    def log_message(self, *args):
        pass


class TestParse(unittest.TestCase):
    def test_parse_ports(self):
        self.assertEqual(ns.parse_ports("22,80,8000-8002"), [22, 80, 8000, 8001, 8002])
        self.assertIn(443, ns.parse_ports("common"))
        with self.assertRaises(ValueError):
            ns.parse_ports("99999")

    def test_parse_target(self):
        self.assertEqual(ns.parse_target("https://example.com:8443/x"), ("example.com", "https", 8443))
        self.assertEqual(ns.parse_target("127.0.0.1:8080"), ("127.0.0.1", None, 8080))

    def test_analyse_missing_headers(self):
        findings = ns.analyse_web({"headers": {}, "set_cookie": "id=1", "tls": False}, None)
        titles = " ".join(f.title for f in findings)
        self.assertIn("CSP", titles)
        self.assertIn("Cookie", titles)


class TestIntegration(unittest.TestCase):
    def test_scan_local_http_server(self):
        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            result = asyncio.run(ns.scan_target(f"127.0.0.1:{port}", [port], timeout=2.0, concurrency=10))
        finally:
            server.shutdown()
            server.server_close()
        self.assertIn(port, [p.port for p in result.open_ports])
        self.assertTrue(any("CSP" in f.title for f in result.findings))
        self.assertLess(result.score, 100)


if __name__ == "__main__":
    unittest.main()
