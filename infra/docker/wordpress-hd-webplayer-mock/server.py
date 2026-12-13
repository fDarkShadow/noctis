#!/usr/bin/env python3
"""WordPress HD Webplayer mock — playlist.php videoid UNION SQL injection.

HDWP_MODE:
  vuln     videoid is placed in the SQL query of a 7-column statement: a UNION SELECT of exactly 7 columns whose first column
           is CONCAT(0x4e4f43544953,A*B) shows NOCTIS<A*B> in the XML playlist (the product is computed here).
  patched  videoid is cast to an integer: no injected value is ever shown.
  echo     honeypot printing the whole query string in a playlist on every request (never a computed value).
HDWP_PLUGIN  plugin folder, default "hd-webplayer". HDWP_DIR  install folder, default "".
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote_plus, urlsplit

from mocklib import serve

MODE = os.environ.get("HDWP_MODE", "patched")
PLUGIN = os.environ.get("HDWP_PLUGIN", "hd-webplayer")
DIR = os.environ.get("HDWP_DIR", "")
COLS = 7
UNION = re.compile(r"^1\s+/\*!UNION\*/\s+/\*!SELECT\*/\s+CONCAT\(0x4e4f43544953,(\d+)\*(\d+)\)((?:,\d+)*)$", re.I)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/xml"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlsplit(self.path)
        if MODE == "echo" and u.path.endswith("playlist.php"):
            return self._send(200, "<playlist><title>%s</title></playlist>" % unquote_plus(u.query))
        if u.path != "%s/wp-content/plugins/%s/playlist.php" % (DIR, PLUGIN):
            return self._send(404, "Not Found", "text/html")
        vid = parse_qs(u.query, keep_blank_values=True).get("videoid", [""])[0]
        title = ""
        if MODE == "vuln":
            m = UNION.match(vid)
            if m and m.group(3).count(",") == COLS - 1:
                title = "NOCTIS%d" % (int(m.group(1)) * int(m.group(2)))
        self._send(200, "<playlist><title>%s</title><!-- hdwebplayer.com --></playlist>" % title)

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
