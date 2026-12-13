#!/usr/bin/env python3
import os
from html import escape
from urllib.parse import urlsplit, parse_qs
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN_MODE = os.environ.get("TOMATOCART_MODE", "patched") == "vuln"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlsplit(self.path)
        if u.path in ("/", "/index.php"):
            self._send(200, "<html><head><title>TomatoCart</title></head><body>"
                            "<div id='footer'>Powered by <a href='http://www.tomatocart.com'>TomatoCart</a></div>"
                            "</body></html>")
        elif u.path == "/info.php":
            # raw query: the real page takes faqs_id from the key after "faqs"
            q = parse_qs(u.query, keep_blank_values=True)
            if "faqs" in q:
                v = q.get("faqs_id", [""])[0]
                shown = v if VULN_MODE else escape(v)
                self._send(200, "<html><body><h1>FAQs</h1>"
                                "<script type='text/javascript'>var faqs_id = '%s';</script>"
                                "</body></html>" % shown)
            else:
                self._send(200, "<html><body>Info</body></html>")
        elif u.path == "/json.php":
            q = parse_qs(u.query, keep_blank_values=True)
            mod = q.get("module", [""])[0].split("\x00")[0]
            if q.get("action", [""])[0] == "3" and mod.startswith("../") and mod.endswith("/etc/passwd"):
                # vulnerable include: only the real file resolves; absent paths print nothing
                if VULN_MODE and "noctis-absent" not in mod:
                    self._send(200, "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n")
                else:
                    self._send(200, "{}")
            else:
                self._send(200, "{}")
        else:
            self._send(404, "<html><body>404 Not Found</body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
