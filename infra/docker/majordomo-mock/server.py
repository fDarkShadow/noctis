#!/usr/bin/env python3
"""MajorDoMo mock: home page, PHP console, rc/index.php, commands, saverestore and market modules.

MAJORDOMO_MODE: vuln (before the February 2026 fixes), patched, other (unrelated site).
"""
import os
import re
import time
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("MAJORDOMO_MODE", "patched")
# "redirect": password-protected home page, identified from the script file only.
HOME_REDIRECT = os.environ.get("MAJORDOMO_HOME") == "redirect"

HOME = (b"<html><head><title>MajordomoSL</title></head><body><script>"
        b"serverUrl += \"//\" + loc.hostname + ':8001/majordomo';</script></body></html>")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body=b"", headers=None):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        for name, value in (headers or {}).items():
            self.send_header(name, value)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        q = {k: v[0] for k, v in parse_qs(url.query, keep_blank_values=True).items()}
        vuln = MODE == "vuln"

        if MODE == "other":
            # Unrelated site answering every path: the product gate must stop the feeds.
            return self._send(200, "<html><title>Welcome</title>command not found</html>")

        if url.path == "/":
            if HOME_REDIRECT:
                return self._send(302, headers={"Location": "/popup/users.html"})
            return self._send(200, HOME)

        if url.path == "/js/scripts.js":
            return self._send(200, "function secondsToHms(d, lang_h = '', lang_m = '', lang_s = '') {}")

        if url.path == "/admin.php" and q.get("op") == "console":
            if not vuln:
                return self._send(403, "Authentication required")
            m = re.fullmatch(r"echo 'NOCTIS'\.\((\d+)\*(\d+)\);", q.get("command", ""))
            out = "NOCTIS%d" % (int(m[1]) * int(m[2])) if m else ""
            return self._send(200, out)

        if url.path == "/rc/index.php":
            command = q.get("command", "")
            if not vuln and not re.fullmatch(r"[A-Za-z0-9_]+", command):
                return self._send(200, "invalid command name")
            if command != "displayon":
                return self._send(200, "command not found")
            # Only the unfixed build evaluates $(...) inside param.
            m = re.search(r"\$\(curl -s -m 5 (http://\S+)", q.get("param", ""))
            if vuln and m:
                try:
                    urllib.request.urlopen(m[1], timeout=5).read()
                except OSError:
                    pass
            return self._send(200, "OK")

        if url.path == "/objects/" and q.get("module") == "commands":
            m = re.search(r"' UNION SELECT SLEEP\((\d+)\)#$", q.get("parent", ""))
            if vuln and m:
                time.sleep(min(int(m[1]), 10))
            return self._send(200)

        if url.path == "/objects/" and q.get("module") == "market":
            if vuln and q.get("mode") == "uninstall" and q.get("name") and "prj" in q:
                return self._send(302, headers={
                    "Location": "/objects/index.php?prj=noctis&md=market&inst=&err_msg=&ok_msg=Uninstalled"})
            return self._send(200)

        if url.path == "/objects/" and q.get("module") == "saverestore":
            if vuln and q.get("mode") == "auto_update_settings" and "prj" in q:
                return self._send(302, headers={
                    "Location": "/objects/index.php?prj=noctis&md=saverestore&inst=&ok_msg=Data+has+been+saved%21"})
            return self._send(200)

        return self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
