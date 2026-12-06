#!/usr/bin/env python3
"""Mock for CVE-2015-1477 / CVE-2015-1478 (Joomla! CMSJunkie J-ClassifiedsManager).
Vuln: the id parameter of /classifieds/offerring-ads reaches the SQL query unescaped (a UPDATEXML
error carries the database-computed value, like MySQL would) and the view parameter of /classifieds
is printed unescaped. Patched: id is cast to int, view is HTML-escaped."""
import html, os, re, urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN = os.environ.get("JCLASSIFIEDS_MODE", "patched") == "vuln"
XPATH = re.compile(r"updatexml\(1,concat\(0x7e,(\d+)\*(\d+)\),1\)", re.I)
BASES = ("/jclassifiedsmanager/classifieds", "/joomla/jclassifiedsmanager/classifieds")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urllib.parse.urlparse(self.path)
        q = urllib.parse.parse_qs(u.query)
        for base in BASES:
            if u.path == base + "/offerring-ads":
                ad = q.get("id", ["1"])[0]
                if not VULN:
                    return self._send(200, "<html><body>Ad %d</body></html>" % (int(ad) if ad.isdigit() else 0))
                m = XPATH.search(ad)
                if m:
                    return self._send(200, "<html><body>Database error: XPATH syntax error: '~%d'</body></html>"
                                      % (int(m.group(1)) * int(m.group(2))))
                if ad.isdigit():
                    return self._send(200, "<html><body>Ad %s</body></html>" % ad)
                return self._send(200, "<html><body>Database error: You have an error in your SQL syntax</body></html>")
            if u.path == base:
                view = q.get("view", ["classifieds"])[0]
                shown = view if VULN else html.escape(view)
                return self._send(200, "<html><body><h1>Classifieds</h1><div>View: %s</div></body></html>" % shown)
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
