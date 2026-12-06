#!/usr/bin/env python3
"""Mock for Joomla! 1.5.x filter_order SQL injection (CVE-2010-4166 / CVE-2010-4696).

JOOMLA_FO_MODE: vuln (MySQL >= 5.1: UpdateXML error), vuln_legacy (MySQL 5.0:
no UpdateXML, a NUL byte prints the mysql_num_rows warning), patched (filter_order whitelisted).
The mock really evaluates `select A*B` inside the payload, so a feed that
matches the request instead of the computed result gets no hit.
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("JOOMLA_FO_MODE", "patched")
LIST_PAGES = ("com_weblinks", "com_contact")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode("latin-1", "replace")
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        # raw query: http.server keeps it as sent
        parts = urlsplit(self.path)
        if parts.path not in ("/index.php",):
            return self._send(404, "Not found")
        q = parts.query
        if not any("option=" + p in q for p in LIST_PAGES):
            return self._send(200, "<html><body>Home</body></html>")
        m = re.search(r"(?:^|&)filter_order=([^&]*)", q)
        fo = m.group(1) if m else ""
        if MODE == "vuln" and fo.lower().startswith("updatexml("):
            m2 = re.search(r"select(?:%20|\+| )(\d+)\*(\d+)", fo, re.I)
            if m2:
                val = int(m2.group(1)) * int(m2.group(2))
                return self._send(500, "<html><body>Error: DB function failed with error "
                                  "number 1105<br />XPATH syntax error: &#039;~%d~&#039; SQL=SELECT ... "
                                  "ORDER BY updatexml(1,concat(0x7e,(select 191*7),0x7e),1)</body></html>" % val)
        if MODE == "vuln_legacy":
            if fo.lower().startswith("updatexml("):
                return self._send(500, "<html><body>DB function failed with error number 1305<br />"
                                  "FUNCTION updatexml does not exist</body></html>")
            if "%00" in fo:
                return self._send(200, "<html><body><br /><b>Warning</b>: mysql_num_rows(): supplied "
                                  "argument is not a valid MySQL result resource in <b>/libraries/joomla/"
                                  "database/database/mysql.php</b> on line <b>344</b><br /></body></html>")
        return self._send(200, "<html><body>Category listing</body></html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
