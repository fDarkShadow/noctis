#!/usr/bin/env python3
"""Twenty (CVE-2026-137584), Bazarr on Windows (CVE-2026-137585), WordPress File Upload
(CVE-2026-134173) and Swift Performance Lite (CVE-2026-119153) mock.
LOT254_MODE: vuln | patched | other (unrelated site answering 200) | everywhere (Bazarr
front, but every unknown path returns win.ini — a catch-all server)."""
import json
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import unquote

from mocklib import serve

MODE = os.environ.get("LOT254_MODE", "patched")
VULN = MODE == "vuln"
WIN_INI = "; for 16-bit app support\r\n[fonts]\r\n[extensions]\r\n[mci extensions]\r\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if MODE == "other":
            return self._send(200, "<html>Welcome</html>", "text/html")
        if path == "/client-config":
            version = "v2.49.0" if VULN else "v2.50.0"
            return self._send(200, json.dumps({
                "appVersion": version, "authProviders": {"password": True},
                "isMultiWorkspaceEnabled": True, "isEmailVerificationRequired": False,
                "defaultSubdomain": "app"}, separators=(",", ":")), "application/json")
        if path == "/manifest.webmanifest":
            return self._send(200, '{"name":"Bazarr","short_name":"Bazarr"}',
                              "application/manifest+json")
        if path == "/wp-content/plugins/wp-file-upload/readme.txt":
            version = "5.3.1" if VULN else "5.3.2"
            return self._send(200, "=== Iptanus File Upload ===\nStable tag: %s\n" % version)
        if path == "/wp-content/plugins/swift-performance-lite/readme.txt":
            top = "2.3.7.5 - 04/11/2026" if VULN else "2.3.7.6 - 09/11/2026"
            return self._send(200, "=== Swift Performance Lite ===\n\n== Changelog ==\n"
                              "%s\n[IMPROVE] Escaping\n\n2.3.7.4 - 16/10/2026\n[FIX] x\n" % top)
        decoded = unquote(path)
        if MODE == "everywhere":
            return self._send(200, WIN_INI)
        if decoded.startswith("/workbox-") and "/.." in decoded:
            if not VULN:
                return self._send(404, "")
            if decoded.endswith("/windows/win.ini"):
                return self._send(200, WIN_INI, "application/octet-stream")
            return self._send(500, "Internal Server Error")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
