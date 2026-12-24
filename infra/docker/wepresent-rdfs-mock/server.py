#!/usr/bin/env python3
import os
import re
import time
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs

from mocklib import serve

MODE = os.environ.get("WIPG_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    server_version = "boa"
    sys_version = ""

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

    def _form(self):
        n = int(self.headers.get("Content-Length") or 0)
        return {k: v[0] for k, v in parse_qs(self.rfile.read(n).decode(), keep_blank_values=True).items()}

    # MODE: vuln | nowget (runs commands, no callback) | patched (input checked) | slow (every answer is slow, no injection) | other
    FORM = "<html><form>Follow administrator instructions to enter the complete path<input name=Client></form></html>"

    def do_GET(self):
        if self.path == "/cgi-bin/rdfs.cgi" and MODE != "other":
            self._send(200, self.FORM)
        else:
            self._send(404, "Not found")

    def do_POST(self):
        form = self._form()
        if self.path != "/cgi-bin/rdfs.cgi" or MODE == "other":
            self._send(404, "Not found")
            return
        client = form.get("Client", "")
        if MODE == "slow":
            time.sleep(5)
        if MODE in ("vuln", "nowget"):
            m = re.fullmatch(r";sleep (\d+);", client)
            if m:
                time.sleep(min(int(m.group(1)), 10))
            m = re.fullmatch(r";wget -qO /dev/null (http://\S+);", client)
            if m and MODE == "vuln":
                try:
                    urllib.request.urlopen(m.group(1), timeout=5).read()
                except OSError:
                    pass
        self._send(200, self.FORM)


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
