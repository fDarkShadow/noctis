#!/usr/bin/env python3
import os
from html import escape
from urllib.parse import urlsplit, parse_qs
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN_MODE = os.environ.get("ARCHIVA_MODE", "patched") == "vuln"
# Footer version shown on every page (CVE-2011-1077 version check); an empty value drops the footer.
ARCHIVA_VERSION = os.environ.get("ARCHIVA_VERSION", "1.3.4")

# Archiva home page (index.action) names the product in the title, both modes.
FOOTER = ('<div id="footer"><a target="_blank" href="http://archiva.apache.org/">Apache Archiva %s</a></div>' % ARCHIVA_VERSION
          if ARCHIVA_VERSION else "")
HOME = "<html><head><title>Apache Archiva :: Welcome</title></head><body><h1>Apache Archiva</h1>%s</body></html>" % FOOTER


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

    def do_GET(self):
        sp = urlsplit(self.path)
        # CVE-2024-27139: public runtime information service of the web interface (1.4-M3 and later).
        if sp.path == "/restServices/archivaUiServices/runtimeInfoService/archivaRuntimeInfo/en" \
                and ARCHIVA_VERSION.startswith(("1.4", "2.")):
            self._send(200, '{"devMode":false,"version":"%s","copyrightRange":"2005 - 2024",'
                            '"cookieInformation":{"path":"/"}}' % ARCHIVA_VERSION, "application/json")
        elif sp.path in ("/", "/index.action"):
            self._send(200, HOME)
        elif sp.path == "/admin/addLegacyArtifactPath!commit.action":
            q = parse_qs(sp.query)
            vals = [v[0] for v in q.values()]
            shown = "/".join(vals if VULN_MODE else [escape(v) for v in vals])
            self._send(200, "<html><head><title>Apache Archiva :: Add Legacy Path</title></head>"
                            "<body><div class=\"errorMessage\">Invalid entry: %s</div></body></html>" % shown)
        else:
            self._send(404, "<html><body>404 Not Found</body></html>")

    def do_POST(self): self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
