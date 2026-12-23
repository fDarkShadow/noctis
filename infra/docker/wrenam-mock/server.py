#!/usr/bin/env python3
"""Wren:AM status page and password reset page (CVE-2026-142005). Modes (WRENAM_MODE): vuln, patched (class allow list), reflect (echoes anything), openam (same flaw, not Wren:AM)."""
import base64
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("WRENAM_MODE", "patched")
PREFIX = "/auth"


def echoed(value):
    if MODE == "reflect":
        return value
    try:
        data = base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))
    except ValueError:
        return ""
    if not data.startswith(b"\xac\xed\x00\x05"):
        return ""
    if MODE == "patched" and b"java.util.BitSet" in data:
        return ""
    return value


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlsplit(self.path)
        if url.path == PREFIX + "/isAlive.jsp":
            title = "OpenAM" if MODE == "openam" else "Wren:AM"
            return self._send(200, "<!DOCTYPE html><html><head><title>%s</title></head><body></body></html>" % title)
        if url.path != PREFIX + "/ui/PWResetUserValidation":
            return self._send(404, "Not found")
        value = echoed(parse_qs(url.query).get("jato.clientSession", [""])[0])
        value = value.replace("&", "&amp;").replace('"', "&quot;").replace("<", "&lt;")
        self._send(200, '<html><head><title>OpenAM (Password Reset)</title></head><body><form>'
                        '<input type="hidden" name="jato.clientSession" value="%s"></form></body></html>' % value)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
