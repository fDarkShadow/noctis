#!/usr/bin/env python3
"""Mock for phpMyAdmin <= 3.3.8.1 error.php BBCode injection (CVE-2010-4480).

error.php converts [a@URL@target]text[/a] in its 'error' parameter into a live
<a href> link and writes 'type' into the page heading.

Modes (PMA4480_MODE):
  vuln     3.3.8.1: BBCode rendered as a link, type written raw.
  echo     phpMyAdmin look-alike behind a reflector: error.php renders the
           link AND every other path echoes the query (TN: witness).
  patched  3.3.9: BBCode shown as escaped text.
PMA4480_DIR (default /phpmyadmin): install directory ("" = web root).
"""
import html
import os
import re
import urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("PMA4480_MODE", "patched")
BASE = os.environ.get("PMA4480_DIR", "/phpmyadmin").rstrip("/")
BB = re.compile(r"\[a@([^@\]]+)@([^\]]+)\](.*?)\[/a\]", re.S)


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
        u = urllib.parse.urlsplit(self.path)
        q = urllib.parse.parse_qs(u.query, keep_blank_values=True)
        if u.path == BASE + "/index.php":
            self._send(200, "<html><head><title>phpMyAdmin</title></head>"
                       "<body><h1>Welcome to phpMyAdmin</h1></body></html>\n")
        elif u.path == BASE + "/error.php":
            typ = q.get("type", [""])[0]
            err = html.escape(q.get("error", [""])[0])
            if MODE in ("vuln", "echo"):
                err = BB.sub(lambda m: f'<a href="{m.group(1)}" target="{m.group(2)}">{m.group(3)}</a>', err)
                typ = html.escape(typ)
            else:
                typ = html.escape(typ)
            self._send(200, f"<html><body><h1>phpMyAdmin - {typ}</h1><p>{err}</p></body></html>\n")
        elif MODE == "echo":
            self._send(200, "<html><body>" + urllib.parse.unquote(u.query) + "</body></html>")
        else:
            self._send(404, "Not found")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
