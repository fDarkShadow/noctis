#!/usr/bin/env python3
import itertools
import os
import re
import secrets
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

# vuln | patched | echo (input reflected, never evaluated) | slow (every reply delayed)
# token (vulnerable, a fresh random token in every page) | alternate (two pages in turn)
MODE = os.environ.get("HOMEY_MODE", "patched")


HITS = itertools.count()


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        if MODE == "token":
            body += "<input type='hidden' value='%s'>" % secrets.token_hex(16)
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        if MODE == "alternate":
            extra = "<p>served by the first backend of this cluster</p>" if next(HITS) % 2 == 0 else ""
            self._send(200, "<html><body>Welcome</body></html>" + extra)
            return
        if MODE == "slow":
            time.sleep(4)
        if MODE == "echo":
            self._send(200, "<html><body>Searched for %s (%s)</body></html>" % (unquote(url.query), url.query))
            return
        if url.path == "/rooms/ajax_refresh_subtotal":
            value = query.get("hosting_id", [""])[0]
            found = re.fullmatch(r"1' AND \(SELECT 1 FROM \(SELECT SLEEP\((\d)\)\)a\)-- -", value)
            if MODE in ("vuln", "token") and found:
                time.sleep(int(found.group(1)))
            self._send(200, '{"available":true,"subtotal":"120","currency":"USD"}')
            return
        columns = {"/admin/cms_getpagetitle.php": "catid", "/admin/getcmsdata.php": "pt", "/admin/getrecord.php": "val"}
        if url.path in columns:
            value = query.get(columns[url.path], [""])[0]
            found = re.fullmatch(r"-1' OR (\d)\*(\d)=(\d) -- ", value)
            rows = ""
            if MODE in ("vuln", "token") and found and int(found[1]) * int(found[2]) == int(found[3]):
                rows = "<option>About us</option><option>Terms of service</option>"
            elif value == "1":
                rows = "<option>About us</option>"
            self._send(200, "<select>%s</select>" % rows)
            return
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
