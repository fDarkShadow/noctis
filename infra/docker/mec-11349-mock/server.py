#!/usr/bin/env python3
"""Mock of the Modern Events Calendar mec_list_load_more AJAX action (CVE-2026-11349).

MEC_MODE  vuln     6.5.6: SLEEP(n) in atts[include][] delays the reply
          patched  7.34.0: the value is cast to an integer
          readme   vulnerable version announced by readme.txt, the database never delays
          asset    vulnerable version announced only by the home page script
          slow     patched, but every AJAX reply takes 6 s
          other    another WordPress site without the plugin
MEC_DIR   directory WordPress lives under (default "")
"""
import os
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("MEC_MODE", "patched")
DIR = os.environ.get("MEC_DIR", "")
VERSION = "7.34.0" if MODE in ("patched", "slow") else "6.5.6"
BODY = ('{"html":"<div class=\\"mec-wrap \\"></div>","end_date":"26-12-23",'
        '"offset":0,"count":0,"has_more_event":1}')


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlsplit(self.path)
        path = url.path
        if MODE == "other":
            if path.endswith("admin-ajax.php"):
                return self._send(400, "0")
            return self._send(200, "<html><body>Blog</body></html>")
        if path == DIR + "/wp-admin/admin-ajax.php":
            query = parse_qs(url.query)
            if query.get("action") != ["mec_list_load_more"]:
                return self._send(400, "0")
            if MODE == "vuln":
                m = re.search(r"SLEEP\((\d+)\)", query.get("atts[include][]", [""])[0])
                if m:
                    time.sleep(min(int(m.group(1)), 10))
            if MODE == "slow":
                time.sleep(6)
            return self._send(200, BODY)
        if path == DIR + "/wp-content/plugins/modern-events-calendar-lite/readme.txt" and MODE != "asset":
            return self._send(200, f"=== Modern Events Calendar Lite ===\nStable tag: {VERSION}\n", "text/plain")
        if path == DIR + "/":
            return self._send(200, "<html><script src='/wp-content/plugins/modern-events-calendar-lite/"
                                   f"assets/js/frontend.js?ver={VERSION}'></script></html>")
        return self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
