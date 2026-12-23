#!/usr/bin/env python3
"""Lot 565 mock.

Joomla web installer (CVE-2026-123214), Electerm MCP server (CVE-2026-136630), PrestaShop phsuperpack config.xml
(CVE-2026-114346), DIGIT access control action validation (CVE-2026-136706). LOT565_MODE: vuln / patched.
LOT565_STATE: other (an unrelated site) / catchall (every request gets the installer page) / fresh (Joomla not yet
installed) / echo (the DIGIT endpoint always answers the same value).
"""
import json
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

VULN = os.environ.get("LOT565_MODE", "patched") == "vuln"
STATE = os.environ.get("LOT565_STATE", "")
PHSUPERPACK = os.environ.get("LOT565_PHSUPERPACK") or ("3.0.25" if VULN else "3.0.26")

INSTALLER = ('<!DOCTYPE html>\n<html lang="en-gb">\n<head>\n<meta name="generator" content="Joomla! - Open Source '
             'Content Management">\n<title>Joomla Installer</title>\n</head>\n<body class="j-install"></body>\n</html>\n')
# the breakout the test sends in actionUrl, with its arithmetic condition
INJECTION = re.compile(r"' UNION ALL SELECT 1 WHERE (\d+)\*(\d+)='?(\d+)$")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", headers=()):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for k, v in headers:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path
        if STATE == "catchall":
            return self._send(200, INSTALLER)
        if STATE == "other":
            return self._send(404, "Not found")
        if path == "/configuration.php":
            return self._send(404, "Not found") if STATE == "fresh" else self._send(200, "")
        if path == "/installation/index.php":
            return self._send(200, INSTALLER) if VULN else self._send(403, INSTALLER)
        if path == "/modules/phsuperpack/config.xml":
            return self._send(200, '<?xml version="1.0" encoding="UTF-8" ?>\n<module>\n<name>phsuperpack</name>\n'
                              f'<version><![CDATA[{PHSUPERPACK}]]></version>\n</module>\n', "application/xml")
        self._send(404, "Not found")

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("utf-8", "replace")
        path = urlsplit(self.path).path
        if STATE in ("other", "catchall"):
            return self._send(200, INSTALLER)
        if path == "/mcp":
            return self._mcp()
        if path == "/access/v1/actions/_validate":
            return self._digit(raw)
        self._send(404, "Not found")

    def _mcp(self):
        if not VULN:
            return self._send(401, '{"jsonrpc":"2.0","error":{"code":-32600,"message":"Unauthorized: invalid or '
                              'missing API key"},"id":null}', "application/json")
        self._send(200, json.dumps({"jsonrpc": "2.0", "id": 1, "result": {
            "protocolVersion": "2025-11-25", "capabilities": {},
            "serverInfo": {"name": "electerm-mcp-server", "version": "1.0.0"}}}, separators=(",", ":")),
            "application/json", [("mcp-session-id", "mocksid")])

    def _digit(self, raw):
        try:
            url = json.loads(raw)["validateAction"]["actionUrl"]
        except (ValueError, KeyError, TypeError):
            return self._send(400, "Bad request")
        m = INJECTION.search(url)
        allowed = STATE == "echo" or bool(VULN and m and int(m[1]) * int(m[2]) == int(m[3]))
        self._send(200, json.dumps({"responseInfo": {"status": "200 OK"}, "actionValidation": {
            "allowed": "TRUE" if allowed else "FALSE"}}, separators=(",", ":")), "application/json")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
