#!/usr/bin/env python3
"""Cisco IOS XE web UI WSMA mock (CVE-2023-20198).

CISCO_MODE:
  vuln         nginx front decodes the path once; a doubly-encoded path
               (/%2577eb%2575i_%2577sma_Http) escapes the protected location
               and reaches the WSMA handler, which runs execCLI unauthenticated.
               A singly-encoded path decodes to the protected location → 401.
  vuln_single  front that matches the raw (undecoded) path: only the
               singly-encoded /%77eb%75i_%77sma_Http reaches WSMA (decoded
               once by iosd); the doubly-encoded one is a 404 there. Proves
               the feed's last loop path on its own.
  patched      fixed release: every WSMA path answers 401.
  login        fixed release behind the web UI: login page on /, a 404 page
               on anything else — both with the Cisco copyright footer and
               the word "execLog" in a script (old feed false positive).
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote

from mocklib import serve

MODE = os.environ.get("CISCO_MODE", "patched")

WSMA_PATHS = {"/webui_wsma_http", "/webui_wsma_https"}

SHOW_VERSION = (
    "Cisco IOS XE Software, Version 17.06.05\n"
    "Cisco IOS Software [Bengaluru], Catalyst L3 Switch Software "
    "(CAT9K_IOSXE), Version 17.6.5, RELEASE SOFTWARE (fc2)\n"
    "Technical Support: http://www.cisco.com/techsupport\n"
    "Copyright (c) 1986-2023 by Cisco Systems, Inc.\n"
)

FOOTER = (
    '<div class="footer">&copy; 2005-2023 Cisco Systems, Inc. All rights '
    "reserved.</div><script>var execLog = [];</script>"
)
LOGIN_PAGE = "<html><head><title>Cisco Web UI</title></head><body><form>Username Password</form>" + FOOTER + "</body></html>"
NOT_FOUND_PAGE = "<html><head><title>404 Not Found</title></head><body><h1>Not Found</h1>" + FOOTER + "</body></html>"


def wsma_reply(correlator, cmd):
    if cmd.strip() == "show version":
        text = SHOW_VERSION
    else:
        text = cmd + "\n% Invalid input detected at '^' marker.\n"
    return (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<SOAP:Envelope xmlns:SOAP="http://schemas.xmlsoap.org/soap/envelope/" '
        'xmlns:SOAP-ENC="http://schemas.xmlsoap.org/soap/encoding/" '
        'xmlns:xsd="http://www.w3.org/2001/XMLSchema" '
        'xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">'
        "<SOAP:Header></SOAP:Header><SOAP:Body>"
        f'<response xmlns="urn:cisco:wsma-exec" correlator="{correlator}" success="1">'
        "<execLog><dialogueLog><received><text>"
        f"{text}"
        "</text></received></dialogueLog></execLog></response>"
        "</SOAP:Body></SOAP:Envelope>"
    )


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _reaches_wsma(self, raw):
        once = unquote(raw)
        if MODE == "vuln_single":
            # raw path never matches the protected location; iosd decodes once.
            return raw.lower() not in WSMA_PATHS and once.lower() in WSMA_PATHS
        if MODE != "vuln" or once.lower() in WSMA_PATHS:
            # nginx decoded it to the protected location: auth required.
            return False
        # nginx did not match it; iosd decodes a second time.
        return unquote(once).lower() in WSMA_PATHS

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length).decode("utf-8", "replace") if length else ""
        raw = self.path.split("?")[0]
        if MODE == "login":
            self._send(404, NOT_FOUND_PAGE)
            return
        if self._reaches_wsma(raw):
            corr = re.search(r'correlator="([^"]*)"', body)
            cmd = re.search(r"<cmd>(.*?)</cmd>", body, re.S)
            self._send(200, wsma_reply(corr.group(1) if corr else "", cmd.group(1) if cmd else ""), "text/xml")
        elif unquote(unquote(raw)).lower() in WSMA_PATHS:
            self._send(401, "Unauthorized", "text/plain")
        else:
            self._send(404, "Not found", "text/plain")

    def do_GET(self):
        if MODE == "login":
            if self.path.split("?")[0] in ("/", "/webui", "/webui/"):
                self._send(200, LOGIN_PAGE)
            else:
                self._send(404, NOT_FOUND_PAGE)
            return
        self._send(404, "Not found", "text/plain")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
