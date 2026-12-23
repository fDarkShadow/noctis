#!/usr/bin/env python3
import os
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

# vuln | patched | echo (input reflected, never evaluated) | slow (every reply delayed)
MODE = os.environ.get("RENTACAR_MODE", "patched")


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
        if url.path == "/arac-listesi.html":
            value = query.get("klima[]", [""])[0]
            found = re.fullmatch(r"1 AND (\d)\*(\d)=(\d) AND 695=695", value)
            if MODE == "vuln" and found:
                match = int(found[1]) * int(found[2]) == int(found[3])
            else:
                match = value.startswith("1")
            cars = "<div class='arac'><h3>Fiat Egea</h3><span>Klima</span></div>" if match else "<p>Sonuc bulunamadi</p>"
            self._send(200, "<html><head><title>Arac Listesi</title></head><body>%s</body></html>" % cars)
            return
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
