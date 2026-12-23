#!/usr/bin/env python3
import os
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

# vuln | patched | echo (input reflected, never evaluated) | slow (every reply delayed)
MODE = os.environ.get("HOMEY_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        if MODE == "slow":
            time.sleep(4)
        if MODE == "echo":
            self._send(200, "<html><body>Searched for %s (%s)</body></html>" % (unquote(url.query), url.query))
            return
        if url.path == "/rooms/ajax_refresh_subtotal":
            value = query.get("hosting_id", [""])[0]
            found = re.fullmatch(r"1' AND \(SELECT 1 FROM \(SELECT SLEEP\((\d)\)\)a\)-- -", value)
            if MODE == "vuln" and found:
                time.sleep(int(found.group(1)))
            self._send(200, '{"available":true,"subtotal":"120","currency":"USD"}')
            return
        columns = {"/admin/cms_getpagetitle.php": "catid", "/admin/getcmsdata.php": "pt", "/admin/getrecord.php": "val"}
        if url.path in columns:
            value = query.get(columns[url.path], [""])[0]
            found = re.fullmatch(r"-1' OR (\d)\*(\d)=(\d) -- ", value)
            rows = ""
            if MODE == "vuln" and found and int(found[1]) * int(found[2]) == int(found[3]):
                rows = "<option>About us</option><option>Terms of service</option>"
            elif value == "1":
                rows = "<option>About us</option>"
            self._send(200, "<select>%s</select>" % rows)
            return
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
