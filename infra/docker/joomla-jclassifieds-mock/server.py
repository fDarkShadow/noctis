#!/usr/bin/env python3
"""Joomla J-ClassifiedsManager mock — CVE-2015-1478 (offerring-ads id SQL injection).

JCLASSIFIEDS_MODE:
  vuln     a double quote in id prints a MySQL syntax error echoing the value and the
           component's name (QoD 75).
  patched  id is escaped — never an error.
  other    error printed for a quote, but without the component's name (must stay clean).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs

from mocklib import serve

MODE = os.environ.get("JCLASSIFIEDS_MODE", "patched")
SEF = ("/jclassifiedsmanager/classifieds/offerring-ads", "/joomla/jclassifiedsmanager/classifieds/offerring-ads")
OPT = ("/index.php", "/joomla/index.php")
ERR = ("You have an error in your SQL syntax; check the manual that corresponds to your "
       "MySQL server version for the right syntax to use near '%s' at line 1")
STMT = "<br />SELECT * FROM jos_classifiedsmanager_ads WHERE id=%s"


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
        u = urlsplit(self.path)
        q = parse_qs(u.query, keep_blank_values=True)
        if u.path in SEF:
            ok = True
        elif u.path in OPT:
            ok = q.get("option", [""])[0] == "com_jclassifiedsmanager"
        else:
            ok = False
        if not ok:
            return self._send(404, "Not found")
        v = q.get("id", [""])[0]
        if '"' in v:
            if MODE == "vuln":
                return self._send(200, "<html><body>%s%s</body></html>" % (ERR % v, STMT % v))
            if MODE == "other":
                return self._send(200, "<html><body>%s</body></html>" % (ERR % v))
        return self._send(200, "<html><body><h1>Classifieds</h1></body></html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
