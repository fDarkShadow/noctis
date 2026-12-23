#!/usr/bin/env python3
"""Tdarr help terminal mock (CVE-2022-50919), replies modelled on the 2.00.15 and 2.00.16 images. Nothing is
executed: the mock only computes the product asked for.

MOCK_VARIANT=reflect echoes the posted text back inside an FFmpeg error.
MOCK_VARIANT=windows answers only the Windows "set /a" form."""
import json
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

VULN = os.environ.get("TDARR_MODE", "patched") == "vuln"
VARIANT = os.environ.get("MOCK_VARIANT", "")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8", headers=None):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        try:
            text = json.loads(self.rfile.read(n))["data"]["text"]
        except (KeyError, ValueError, TypeError):
            return self._send(400, "Bad Request")
        if urlsplit(self.path).path != "/api/v2/run-help-command":
            return self._send(404, "Cannot POST")
        out = "ffmpeg version 4.4.1 Copyright (c) 2000-2021 the FFmpeg developers\n"
        if VARIANT == "reflect" or not VULN:
            out += "Unrecognized option '%s'.\nError splitting the argument list: Option not found\n" % text[1:]
        else:
            m = re.search(r"(\d+)\*(\d+)", text)
            product = int(m.group(1)) * int(m.group(2)) if m else 0
            if "echo NOCTIS" in text and VARIANT != "windows":
                out += "NOCTIS%d\n" % product
            elif "set /a" in text and VARIANT == "windows":
                out += str(product)
        return self._send(200, json.dumps(out), "application/json; charset=utf-8")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
