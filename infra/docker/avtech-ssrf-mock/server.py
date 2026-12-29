#!/usr/bin/env python3
"""AVTECH DVR Search.cgi server-side request forgery (CVE-2025-34051).

Modes: vuln (cgi_query fetches ip:port/path), oobonly (same, but the loopback web server is not on
port 80, so only an external address answers), patched (login required), catchall (every URL returns
the capability list), other (nothing there)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
import base64
from urllib.parse import parse_qs, urlsplit
from urllib.request import urlopen
from mocklib import serve

MODE = os.environ.get("AVTECH_SSRF_MODE", "patched")

CAP = "Firmware.Version=1017-1003-1009-1003\nMACAddress=00:0E:53:12:34:56\nProduct.Type=DVR\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8", headers=()):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        if MODE == "catchall":
            return self._send(200, "0\nOK\n" + CAP, "text/plain")
        if MODE == "other" or url.path != "/cgi-bin/nobody/Search.cgi":
            return self._send(404, "Not Found", "text/plain")
        if MODE == "patched":
            return self._send(401, "Unauthorized", "text/plain", [("WWW-Authenticate", 'Basic realm="DVR"')])
        q = {k: v[0] for k, v in parse_qs(url.query).items()}
        if q.get("action") != "cgi_query":
            return self._send(200, "0\nOK\n", "text/plain")
        path = base64.b64decode(q.get("queryb64str", "")).decode("latin-1")
        ip, port = q.get("ip", ""), q.get("port", "80")
        reply = ""
        # Ports 80 and 1 are the recorder's own loopback; anything else (a callback
        # server, also on 127.0.0.1 in CI) is really fetched.
        if ip == "127.0.0.1" and port in ("80", "1"):
            if MODE == "vuln" and port == "80" and path.endswith("Machine.cgi?action=get_capability"):
                reply = CAP
        else:
            try:
                with urlopen("http://%s:%s%s" % (ip, port, path), timeout=5) as r:
                    reply = r.read(4096).decode("latin-1")
            except Exception:
                reply = ""
        self._send(200, "0\nOK\n" + reply, "text/plain")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
