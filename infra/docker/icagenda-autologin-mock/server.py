#!/usr/bin/env python3
"""iCagenda Autologin mock (CVE-2026-154499).

ICA_MODE:
  vuln          4.0.18: a request with icu and icp is redirected without them
  patched       4.0.19: the parameters are ignored
  rewrite       4.0.18 on a site that also redirects /index.php to / (URL rewriting)
  blocked       4.0.18 behind a filter answering 403 to the login parameters (version finding)
  blocked_fixed same filter on 4.0.19
  blocked_pro   same filter on 3.9.18 PRO
  strip         another server that drops icu / icp from any request (not a finding)
  catchall      redirects every request to the home page (not a finding)
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("ICA_MODE", "patched")
VERSIONS = {"patched": "4.0.19", "blocked_fixed": "4.0.19", "blocked_pro": "3.9.18"}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body="", headers=None):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _stripped(self):
        return re.sub(r"&ic[up]=[^&]*", "", self.path)

    def do_GET(self):
        url = urlsplit(self.path)
        q = parse_qs(url.query)
        if MODE == "catchall":
            return self._send(302, headers={"Location": "/"})
        if url.path == "/administrator/components/com_icagenda/icagenda.xml":
            return self._send(200, "<extension><name>iCagenda</name><version>%s</version></extension>"
                              % VERSIONS.get(MODE, "4.0.18"))
        if url.path != "/index.php":
            return self._send(404, "Not Found")
        if MODE.startswith("blocked") and ("icu" in q or "icp" in q):
            return self._send(403, "Forbidden")
        if MODE == "strip" and ("icu" in q or "icp" in q):
            return self._send(302, headers={"Location": self._stripped()})
        if MODE == "rewrite" and not ("icu" in q and "icp" in q):
            return self._send(301, headers={"Location": "/?" + url.query})
        if MODE in ("vuln", "rewrite") and "icu" in q and "icp" in q:
            return self._send(303, headers={"Location": "http://%s%s" % (self.headers.get("Host"), self._stripped())})
        self._send(200, "<html>home</html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
