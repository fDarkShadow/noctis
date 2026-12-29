#!/usr/bin/env python3
"""SonicWall SMA100 mock for CVE-2025-40598 (radiusChallengeLogin reflection).

SMA_MODE: vuln (state reflected unescaped, firmware 10.2.1.15-81sv) | patched (escaped, 10.2.2.1-90sv)
VIEW:     all | noreflect (challenge page absent: only the firmware banner) | nobanner (no firmware
          build on the login page) | drop (the challenge request gets no reply) | other (not an SMA: echoes state unescaped, must stay clean)
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("SMA_MODE", "patched") == "vuln"
VIEW = os.environ.get("VIEW", "all")
FIRMWARE = "10.2.1.15-81sv" if VULN else "10.2.2.1-90sv"


class Handler(BaseHTTPRequestHandler):
    server_version = "nginx" if VIEW == "other" else "SonicWALL SSL-VPN Web Server"
    sys_version = ""

    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        if url.path == "/cgi-bin/welcome":
            if VIEW == "other":
                return self._send(200, "<html><title>Portal</title><body>Sign in</body></html>")
            build = "" if VIEW == "nobanner" else f"<span>{FIRMWARE}</span>"
            return self._send(200, "<html><title>SonicWall - Virtual Office</title><body>SMA 100 "
                                   f"login{build}</body></html>")
        if url.path == "/cgi-bin/radiusChallengeLogin" and VIEW == "drop":
            self.close_connection = True
            return
        if url.path == "/cgi-bin/radiusChallengeLogin" and VIEW != "noreflect":
            state = parse_qs(url.query).get("state", [""])[0]
            if not VULN and VIEW != "other":
                state = html.escape(state, quote=True)
            return self._send(200, f'<html><body><input type="hidden" name="state" value="{state}"></body></html>')
        self._send(404, "Not Found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
