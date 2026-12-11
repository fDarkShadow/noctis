#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

# NETWAVE_MODE: vuln (both disclosures), patched (404), reflect (echoes the path, no markers),
# honeypot (every path answers with both marker sets).
MODE = os.environ.get("NETWAVE_MODE", "patched")

WIFI = "[Default]\nCountryRegion=5\nSSID=NoctisTestNet\nAuthMode=WPAPSK\nWPAPSK=noctis-test-key\n"
STATUS = "var id='0011223344';\nvar alias='cam01';\nvar ddns_host='';\nvar sys_ver='21.37.2.49';\n"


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
        # http.server collapses a leading "//" in self.path; route on the raw request line.
        raw = self.requestline.split(" ")[1].split("?")[0]
        if MODE == "honeypot":
            return self._send(200, WIFI + STATUS)
        if MODE == "reflect":
            return self._send(200, "<html>you asked for %s</html>" % raw, "text/html")
        if MODE == "vuln" and raw == "//etc/RT2870STA.dat":
            return self._send(200, WIFI)
        if MODE == "vuln" and raw == "/get_status.cgi":
            return self._send(200, STATUS)
        self._send(404, "Not found")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
