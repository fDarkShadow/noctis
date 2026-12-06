#!/usr/bin/env python3
import os, re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlparse, parse_qs
from mocklib import serve

# vuln    : a previewed pagelist order value is evaluated (< 2.2.35)
# patched : the order value is rejected
MODE = os.environ.get("PMWIKI_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str): body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        self._send(200, "<html><title>PmWiki</title></html>")

    def do_POST(self):
        if urlparse(self.path).path != "/pmwiki.php":
            return self._send(404, "Not found")
        n = int(self.headers.get("Content-Length", 0) or 0)
        form = parse_qs(self.rfile.read(n).decode(), keep_blank_values=True)
        text = (form.get("text") or [""])[0]
        out = ""
        m = re.fullmatch(r"\(:pagelist order='\]\);echo \"NOCTIS\"\.\((\d+)\*(\d+)\);die;#:\)", text)
        if MODE == "vuln" and form.get("action") == ["edit"] and "preview" in form and "post" not in form and m:
            out = "NOCTIS%d" % (int(m.group(1)) * int(m.group(2)))
        self._send(200, "<html>" + out + "</html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
