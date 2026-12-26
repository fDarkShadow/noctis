#!/usr/bin/env python3
# Mock of the Zimbra admin console public/admin.jsp "packages" inclusion (CVE-2024-33535).
# ZIMBRA_MODE: vuln, patched (packages ignored), catchall (descriptor in every admin page: the control request must
# stop the report), other (descriptor echoed by a page that is not the Zimbra admin console).
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

MODE = os.environ.get("ZIMBRA_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        parts = urlsplit(self.path)
        q = parse_qs(parts.query, keep_blank_values=True)
        xml = ('<?xml version="1.0"?>\n<web-app><filter><filter-class>com.zimbra.cs.servlet.DoSFilter'
               '</filter-class></filter></web-app>\n')
        if MODE == "other":
            return self._send(200, "<html><body>" + xml + "</body></html>")
        if parts.path != "/zimbraAdmin/public/admin.jsp":
            return self._send(404, "Not found")
        page = ('<html><head><script>appContextPath = "/zimbraAdmin";\nappDevMode     = true;</script>\n</head>'
                '<body>%s</body></html>')
        included = ""
        pkg = q.get("packages", [""])[0]
        if MODE == "catchall":
            included = xml
        elif MODE == "vuln" and q.get("dev") == ["1"] and pkg == "../../WEB-INF/web.xml?":
            included = xml
        self._send(200, page % included)

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
