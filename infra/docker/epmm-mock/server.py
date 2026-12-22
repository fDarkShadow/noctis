#!/usr/bin/env python3
import os, re, ssl, threading, time, urllib.parse, urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN_MODE = os.environ.get("EPMM_MODE", "patched") == "vuln"

SSTI_BODY = b'{"error":"Bad Request","localizedMessage":"Format \'Process[pid=1]\' is invalid for featureusage_history","requestStatus":"FAILURE"}'
AUTH_FAIL = b'{"error":"Unauthorized","requestStatus":"FAILURE"}'


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="application/json"):
        if isinstance(body, str): body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path

        # CVE-2026-1281 / CVE-2026-1340: Bash evaluation of the fob URL values.
        if path.startswith(("/mifs/c/appstore/fob/", "/mifs/c/aftstore/fob/")):
            m = re.search(r"h=gPath\[`sleep (\d+)`\]", urllib.parse.unquote(path))
            if VULN_MODE and m:
                time.sleep(min(int(m.group(1)), 15))
            self._send(404, b"Not found", "text/plain")
            return

        if "featureusage" not in path:
            self._send(404, b"Not found", "text/plain")
            return

        if not VULN_MODE:
            self._send(401, AUTH_FAIL)
            return

        params = urllib.parse.parse_qs(parsed.query)
        fmt = params.get("format", [""])[0]

        # OOB path: format contains curl command → extract URL and call back
        curl_match = re.search(r"exec\('curl\s+(http://[^']+)'", fmt)
        if curl_match:
            oob_url = curl_match.group(1)
            try:
                urllib.request.urlopen(oob_url, timeout=5)
            except Exception:
                pass
            self._send(400, SSTI_BODY)
            return

        # SSTI error-based detection path
        if fmt and ("java.lang.Runtime" in fmt or "exec(" in fmt):
            self._send(400, SSTI_BODY)
            return

        # Normal response
        self._send(200, b'{"data":[],"requestStatus":"SUCCESS"}')

    def do_POST(self): self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
