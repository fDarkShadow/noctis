#!/usr/bin/env python3
"""Mock of Joomla with Convert Forms (CVE-2026-65758). Replies follow a Joomla 5.2 lab.

nonsef is 5.2.2 with SEF URLs off (menu link index.php?option=com_convertforms&view=form).

CF_MODE: vuln (5.2.2), patched (5.2.3), nopage (5.2.2 without a form page), subdir (5.2.2 under
/joomla), joomla3 (4.4.16, fixed branch, no form page), public (5.2.3 with a submissions menu item
that is public by choice), echo (catch-all)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("CF_MODE", "patched")
VERSION = {"patched": "5.2.3", "public": "5.2.3", "joomla3": "4.4.16"}.get(MODE, "5.2.2")
PREFIX = "/joomla" if MODE == "subdir" else ""
MANIFEST = f'<?xml version="1.0"?><extension type="component"><name>COM_CONVERTFORMS</name><version>{VERSION}</version></extension>'
HEAD = '<html><head><link href="' + PREFIX + '/media/com_convertforms/css/convertforms.css?345043" rel="stylesheet"></head><body>'
FORM = HEAD + '<div class="convertforms cf cf-hasLabels"><form></form></div></body></html>'
LIST = HEAD + '<div class="convertforms-submissions list"><table><tr><th>ID</th></tr></table></div></body></html>'
DENIED = HEAD + "<div>You are not authorized to access this page.</div></body></html>"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        if MODE == "echo":
            return self._send(200, LIST)
        if url.path == PREFIX + "/administrator/components/com_convertforms/convertforms.xml":
            return self._send(200, MANIFEST, "application/xml")
        if MODE == "nonsef" and url.path == "/index.php":
            if query.get("option") != ["com_convertforms"]:
                return self._send(404, "Not found")
            return self._send(200, LIST if query.get("view") == ["submissions"] else FORM)
        if url.path == "/":
            links = [] if MODE in ("nopage", "joomla3") else [PREFIX + "/index.php/contact-us?id=1"]
            if MODE == "nonsef":
                links = ["/index.php?option=com_convertforms&amp;view=form&amp;id=1"]
            if MODE == "public":
                links = [PREFIX + "/index.php/entries"]
            anchors = "".join(f'<a href="{link}">page</a>' for link in links)
            return self._send(200, f"<html><body>{anchors}</body></html>")
        if MODE == "public" and url.path == PREFIX + "/index.php/entries":
            return self._send(200, LIST)
        if url.path == PREFIX + "/index.php/contact-us" and MODE not in ("nopage", "joomla3"):
            if query.get("view") != ["submissions"]:
                return self._send(200, FORM)
            return self._send(200, DENIED if MODE in ("patched", "public") else LIST)
        self._send(404, "Not found")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
