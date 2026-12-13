#!/usr/bin/env python3
"""Cisco PVC/WVC IP camera mock — built-in account + configuration download.

PVC_MODE:
  vuln     the built-in account logs in (sessionID header) and the session downloads the config
  patched  the built-in account is rejected (no session), downloads refused
  echo     catch-all honeypot: camera headers, any download request returns the config
  nocam    vuln behaviour but a server without the camera headers
The configuration text is encoded with base64 over the camera's custom alphabet.
"""
import base64
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs
from mocklib import serve

MODE = os.environ.get("PVC_MODE", "patched")
STD = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
CUST = "ACEGIKMOQSUWYBDFHJLNPRTVXZacegikmoqsuwybdfhjlnprtvxz0246813579=+"
SESSION = "6f1c2d9a7b"
CONFIG = ("[system]\nhostname=PVC2300\nadmin_name=cisco\nadmin_password=noctis-mock-secret\n"
          "[network]\ndhcp=1\n")


def encode(text):
    b = base64.b64encode(text.encode()).decode()
    return b.translate(str.maketrans(STD, CUST))


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.0"

    def log_message(self, *args): pass

    def version_string(self):
        return "lighttpd/1.4.28" if MODE != "nocam" else "nginx"

    def _send(self, code, body, ct="text/xml", extra=()):
        if isinstance(body, str): body = body.encode()
        self.send_response(code)
        for k, v in extra:
            self.send_header(k, v)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlsplit(self.path)
        q = {k: v[0] for k, v in parse_qs(u.query).items()}
        if u.path == "/":
            hdr = [("WWW-Authenticate", 'Basic realm="IP Camera"')] if MODE != "nocam" else []
            return self._send(401, "<html><body>Unauthorized</body></html>", "text/html", hdr)
        if u.path == "/oamp/System.xml":
            act = q.get("action")
            if act == "login":
                if MODE in ("vuln", "echo", "nocam") and q.get("user") == "L1_admin" and q.get("password") == "L1_51":
                    return self._send(200, "<?xml version=\"1.0\"?><result>ok</result>", extra=[("sessionID", SESSION)])
                return self._send(403, "<result>denied</result>")
            if act == "downloadConfigurationFile":
                ok = self.headers.get("sessionID") == SESSION
                if MODE == "echo" or (MODE in ("vuln", "nocam") and ok):
                    return self._send(200, encode(CONFIG), "application/octet-stream")
                return self._send(401, "<result>denied</result>")
        self._send(404, "Not found", "text/plain")

    def do_HEAD(self): self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
