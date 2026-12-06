#!/usr/bin/env python3
# Mock for ClanLite 2.2006.05.20 — CVE-2008-5214 (service/calendrier.php annee
# reflected XSS) and CVE-2008-5215 (service/profil.php link SQL injection).
#
# CLANLITE_MODE
#   vuln      : annee printed unescaped, link pasted into the query (MySQL
#               syntax error printed on a stray quote).
#   patched   : annee escaped, link cast to an integer.
#   reflector : not ClanLite's code — prints every parameter unescaped and a
#               MySQL error on any request (generic reflector / error page).
# CLANLITE_DIR  install folder, default "/clanlite" ("" = web root).
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("CLANLITE_MODE", "patched")
DIR = os.environ.get("CLANLITE_DIR", "/clanlite")
ERR = ("<b>Warning</b>: mysql_fetch_array(): supplied argument is not a valid MySQL result resource"
       " in <b>/var/www/clanlite/service/profil.php</b> on line <b>12</b><br />\n"
       "You have an error in your SQL syntax; check the manual that corresponds to your MySQL "
       "server version for the right syntax to use near ''' at line 1\n")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode("utf-8", "replace")
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        q = dict(parse_qsl(url.query, keep_blank_values=True))
        page = ("<html><head><title>ClanLite - Portail</title></head><body><h1>ClanLite V2.2006.05.20</h1>\n%s</body></html>")
        if not url.path.startswith(DIR + "/service/"):
            self._send(404, "<html><body>Not Found</body></html>")
            return
        script = url.path[len(DIR + "/service/"):]
        if MODE == "reflector":
            body = "".join("<input value='%s'>\n" % v for v in q.values()) + ERR
            self._send(200, page % body)
        elif script == "index_pri.php":
            self._send(200, page % "<p>Accueil</p>\n")
        elif script == "calendrier.php":
            annee = q.get("annee", "2006")
            shown = annee if MODE == "vuln" else html.escape(annee)
            self._send(200, page % ("<form><input type='hidden' name='annee' value='%s'></form>\n" % shown))
        elif script == "profil.php":
            link = q.get("link", "")
            bad = MODE == "vuln" and not link.isdigit()
            self._send(200, page % (ERR if bad else "<p>Profil %s</p>\n" % html.escape(link[:8] if link.isdigit() else "")))
        else:
            self._send(404, "<html><body>Not Found</body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
