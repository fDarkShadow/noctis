#!/usr/bin/env python3
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit
from mocklib import serve

# vuln: the shell runs what follows the address; patched: the address is validated; always_ok: answers ok to
# everything; echo: repeats the request; other: another product.
MODE = os.environ.get("HIBOS_MODE", "patched")
INJECT = re.compile(r"^256\.256\.256\.256;echo \$\(\(1\+(\d)\)\) received, 0%$")

class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str): body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _route(self, form):
        url = urlsplit(self.path)
        q = parse_qs(url.query)
        if MODE == "echo":
            return self._send(200, self.path)
        if MODE == "other" or url.path != "/manager/radius/server_ping.php":
            return self._send(404, "Not found")
        m = INJECT.match(q.get("ip", [""])[0])
        ok = MODE == "always_ok" or (MODE == "vuln" and m is not None and 1 + int(m.group(1)) == 2)
        self._send(200, "<html><body><script language=\"javascript\">\nparent.doTestResult('%s', '%s');\n</script></body></html>\n"
                   % (q.get("id", [""])[0], "ok" if ok else "no"))

    def do_GET(self):
        self._route({})

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        self._route(parse_qs(self.rfile.read(length).decode("utf-8", "replace")))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
