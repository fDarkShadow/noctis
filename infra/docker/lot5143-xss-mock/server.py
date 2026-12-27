#!/usr/bin/env python3
"""Mitm Bug Tracker (CVE-2024-49224) and Discuz! X3.4 statistics page (CVE-2024-30884).

LOT5143_MODE=vuln      plugin page reflects id (with WordPress slashes); visitors may read Discuz statistics
LOT5143_MODE=patched   no plugin (404); the forum announces another version line, outside the CVE range
LOT5143_MODE=escaped   plugin present but escapes id; X3.4 forum that escapes primarybegin
LOT5143_MODE=noperm    X3.4 forum that refuses the statistics page to visitors
"""
import html
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("LOT5143_MODE", "patched")
SALT = "K2RT_2132_saltkey"
FORMHASH = "b1652de1"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8", cookies=()):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for c in cookies:
            self.send_header("Set-Cookie", c)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlsplit(self.path)
        q = parse_qs(url.query)
        if url.path == "/forum.php":
            version = "X5.0" if MODE == "patched" else "X3.4"
            page = (f'<html><head><meta name="generator" content="Discuz! {version}" /></head><body>'
                    f'<input type="hidden" name="formhash" value="{FORMHASH}" /></body></html>')
            return self._send(200, page, cookies=["K2RT_2132_lastvisit=1", f"{SALT}=Ab12Cd34; path=/", "K2RT_2132_sid=x"])
        if MODE in ("vuln", "escaped"):
            if url.path == "/wp-content/plugins/mitm-bug-tracker/Readme.txt":
                return self._send(200, "=== Mitm Bug Tracker ===\nStable tag: trunk\n", "text/plain")
            if url.path == "/" and q.get("rest_route") == ["/wp/v2/pages"]:
                link = f"http://{self.headers['Host']}/?page_id=4"
                return self._send(200, json.dumps([{"link": link}], separators=(",", ":")).replace("/", "\\/"), "application/json")
            if url.path == "/" and q.get("rest_route"):
                return self._send(200, "[]", "application/json")
            if url.path == "/" and q.get("page_id") == ["4"]:
                value = q.get("id", [""])[0]
                if MODE == "vuln":
                    value = value.replace("\\", "\\\\").replace('"', '\\"')
                else:
                    value = html.escape(value)
                return self._send(200, '<form id="frm_mitm_bug_tracker">'
                                       f'<input type="hidden" name="id" value="{value}" /></form>')
        self._send(404, "Not found")

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", 0))).decode("latin-1")
        url = urlsplit(self.path)
        if url.path != "/misc.php" or MODE == "patched":
            return self._send(404, "Not found")
        q = parse_qs(url.query)
        cookie_ok = f"{SALT}=Ab12Cd34" in self.headers.get("Cookie", "")
        if q.get("formhash") != [FORMHASH] or not cookie_ok:
            return self._send(200, "request_tainting")
        if MODE == "noperm":
            return self._send(200, '<div id="messagetext" class="alert_error"><p>no_privilege_statdata</p></div>')
        value = parse_qs(body).get("primarybegin", [""])[0]
        if MODE != "vuln":
            value = html.escape(value)
        self._send(200, f'<input type="text" name="primarybegin" class="px" value="{value}" />')


if __name__ == "__main__":
    serve(Handler, HTTPServer)
