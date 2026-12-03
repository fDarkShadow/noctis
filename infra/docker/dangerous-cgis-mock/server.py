#!/usr/bin/env python3
"""Mock for tests/vulnerabilities/general/dangerous-cgi-scripts.yaml.

DCGI_MODE:
  vuln     - /cgi-bin/classifieds.cgi, /cgi-bin/cvslog.cgi and /cgi-bin/CSMailto.cgi
             run (200 + generated HTML); any other /cgi-bin path is 404.
  patched  - scripts removed (404), except download.cgi whose Perl SOURCE is served
             as a static file (no ExecCGI): not exploitable, must not be reported.
  soft404  - catch-all: every path answers 200 (custom error page with 200), the
             feed's random-script control must suppress every finding.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("DCGI_MODE", "patched")

RUNNING = {
    "/cgi-bin/classifieds.cgi": "Classifieds",
    "/cgi-bin/cvslog.cgi": "Bonsai CVS log",
    "/cgi-bin/CSMailto.cgi": "csMailto",
}

PERL_SOURCE = "#!/usr/bin/perl\n# download.cgi 1.0 by Matt Wright\nuse strict;\nprint \"Content-type: text/html\\n\\n\";\n"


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
        path = self.path.split("?", 1)[0]
        if MODE == "soft404":
            self._send(200, "<html><body><h1>Sorry, this page does not exist</h1></body></html>")
        elif MODE == "vuln" and path in RUNNING:
            self._send(200, "<html><head><title>%s</title></head><body><form method=post>"
                            "<input type=hidden name=user value=guest></form></body></html>" % RUNNING[path])
        elif MODE == "patched" and path == "/cgi-bin/download.cgi":
            self._send(200, PERL_SOURCE, "text/plain")
        else:
            self._send(404, "<html><body><h1>404 Not Found</h1></body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
