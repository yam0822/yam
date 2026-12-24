import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer

from helpers import FLAG, run
from yam_ctf import web
from yam_ctf.flags import FlagFinder

PAGES = {
    "/": (200, {"Server": "Apache/2.4.1", "Set-Cookie": "session=abc; Path=/"},
          b"<html><!-- TODO remove /admin debug page --><body>hi"
          b"<script src='/app.js'></script></body></html>"),
    "/robots.txt": (200, {}, b"User-agent: *\nDisallow: /secret-" + FLAG + b"\n"),
    "/.git/HEAD": (200, {}, b"ref: refs/heads/main\n"),
    "/app.js": (200, {}, b"var api_key = 'kkkk1234';"),
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        status, headers, body = PAGES.get(self.path.split("?")[0], (404, {}, b"not found"))
        self.send_response(status)
        for name, value in headers.items():
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)


class Web(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = HTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()
        cls.url = f"http://127.0.0.1:{cls.server.server_address[1]}/"

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()

    def test_recon(self):
        findings, blobs, notes = web.recon(self.url, FlagFinder())
        where = " ".join(f.where + f.note for f in findings)
        self.assertIn("TODO", where)
        self.assertIn("Apache", where)
        self.assertIn("Exposed .git", where)
        self.assertIn("api_key", where)
        self.assertTrue(any("robots.txt" in n for n in notes))

    def test_flag_in_robots(self):
        _, out, _ = run("web", self.url)
        self.assertIn(FLAG.decode(), out)

    def test_unreachable(self):
        _, _, notes = web.recon("http://127.0.0.1:1/", FlagFinder())
        self.assertIn("reach", " ".join(notes))

    def test_bad_url(self):
        self.assertEqual(web.recon("ftp://x/", FlagFinder())[2], ["That does not look like an http(s) URL."])

    def test_jwt_none_alg(self):
        import base64
        import json
        head = base64.urlsafe_b64encode(json.dumps({"alg": "none"}).encode()).rstrip(b"=")
        body = base64.urlsafe_b64encode(json.dumps({"user": "admin"}).encode()).rstrip(b"=")
        findings = web._jwt_findings(f"token={head.decode()}.{body.decode()}.")
        self.assertTrue(any("none" in f.note for f in findings))


if __name__ == "__main__":
    unittest.main()
