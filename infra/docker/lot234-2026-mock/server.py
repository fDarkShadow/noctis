#!/usr/bin/env python3
"""Mock for CVE-2026-63644 (bird-lg-go), CVE-2026-125370 (Kubero) and CVE-2026-115934 (Craft CMS).

LOT234_MODE=vuln|patched. LOT234_APP selects a variant: unset serves the three products;
bird-frontend serves only the bird-lg-go frontend API; kubero-noauth is a Kubero with
authentication disabled; catchall answers the same proof-looking body everywhere;
error-on-quote is a non-Craft search page failing on a single quote.
"""
import base64
import hashlib
import hmac
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlparse

from mocklib import serve

VULN = os.environ.get("LOT234_MODE", "patched") == "vuln"
APP = os.environ.get("LOT234_APP", "")
TR = "Modern traceroute for Linux, version 2.1.3\nCopyright (c) 2016  Dmitry Butskoy\n"
SECRET = (b"DO NOT USE THIS VALUE. INSTEAD, CREATE A COMPLEX SECRET AND KEEP IT SAFE "
          b"OUTSIDE OF THE SOURCE CODE.") if VULN else b"a-long-random-secret-set-by-the-operator"
SESSION = json.dumps({"isAuthenticated": True, "version": "v3.1.1", "kubernetesVersion": "unknown"},
                     separators=(",", ":"))


def token_ok(header):
    parts = (header or "").removeprefix("Bearer ").split(".")
    if len(parts) != 3:
        return False
    mac = hmac.new(SECRET, (parts[0] + "." + parts[1]).encode(), hashlib.sha256).digest()
    return hmac.compare_digest(base64.urlsafe_b64encode(mac).rstrip(b"=").decode(), parts[2])


def traceroute(target):
    if not VULN and target.startswith("-"):
        return 400, "Invalid target.\n"
    if target == "--version":
        return 200, TR
    return 500, "Error executing traceroute: exit status 2\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain", headers=()):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlparse(self.path)
        q = parse_qs(url.query, keep_blank_values=True)
        if APP == "catchall":
            body = SESSION if url.path.startswith("/api/") else TR
            self._send(200, body, headers=[("X-Powered-By", "Craft CMS")])
        elif APP == "bird-frontend":
            # the real frontend answers its own HTML page on any /traceroute URL
            self._send(200, "<title>Bird-lg Go - traceroute</title>", "text/html")
        elif url.path == "/traceroute" and APP == "":
            target = q.get("q", [""])[0].strip()
            self._send(*(traceroute(target) if target else (500, "Invalid Request\n")))
        elif url.path == "/api/auth/session":
            if APP == "kubero-noauth" or token_ok(self.headers.get("Authorization")):
                self._send(200, SESSION, "application/json")
            else:
                self._send(401, '{"message":"Unauthorized","statusCode":401}', "application/json")
        elif url.path == "/search/results":
            attr = q.get("q[attribute]", [""])[0]
            powered = [] if APP == "error-on-quote" else [("X-Powered-By", "Craft CMS")]
            broken = VULN and "q[query]" in q and attr.count("'") % 2 == 1
            self._send(500 if broken else 200, "<h1>Results</h1>", "text/html", powered)
        else:
            self._send(404, "Not found")

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        if APP == "catchall":
            self.do_GET()
            return
        if APP != "bird-frontend" or urlparse(self.path).path != "/api/":
            self._send(404, "Not found")
            return
        try:
            req = json.loads(raw)
        except ValueError:
            req = {}
        if req.get("type") == "server_list":
            result = [{"server": "alpha", "data": ""}]
        elif req.get("type") == "traceroute" and req.get("servers") == ["alpha"]:
            result = [{"server": "alpha", "data": traceroute(req.get("args", ""))[1]}]
        else:
            result = []
        self._send(200, json.dumps({"error": "", "result": result}, separators=(",", ":")), "application/json")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
