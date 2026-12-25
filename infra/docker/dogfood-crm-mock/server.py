#!/usr/bin/env python3
"""Dogfood CRM spell checker mock (CVE-2009-20010). Nothing is executed: the injected command is emulated by
matching the `NOCTIS'$((A*B))` expression and computing it.

DOGFOOD_MODE:
  vuln     the posted command runs: the computed marker is listed as a suggestion
  patched  the posted text is escaped: it is only shown back as typed
"""
import html
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs

from mocklib import serve

MODE = os.environ.get("DOGFOOD_MODE", "patched")
FOOT = ('<input type="submit" name="spell_check_complete" value="Finish">'
        '<input type="submit" name="spell_check_sendoff" value="Send E-Mail">')


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _page(self, data):
        options = ""
        m = re.search(r"NOCTIS'\$\(\((\d+)\*(\d+)\)\)", data)
        if m and MODE == "vuln":
            n = "NOCTIS%d" % (int(m.group(1)) * int(m.group(2)))
            options = '<select name="new_word[0]"><option value="%s">%s</select>' % (n, n)
        head = "No errors were found.  Spell Check complete." if not options else "1 spelling error(s) were found."
        self._send(200, '<center>%s</center><form>%s%s<input type="hidden" name="data" value="%s"></form>'
                   % (head, options, FOOT, html.escape(data)))

    def do_GET(self):
        if self.path != "/dogfood/mail/spell.php":
            return self._send(404, "Not found")
        self._page("")

    def do_POST(self):
        n = int(self.headers.get("Content-Length", "0"))
        data = parse_qs(self.rfile.read(n).decode("latin-1")).get("data", [""])[0]
        if self.path != "/dogfood/mail/spell.php":
            return self._send(404, "Not found")
        self._page(data)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
