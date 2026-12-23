#!/usr/bin/env python3
"""phpinfo() page listing request headers. Modes: vuln (FrankenPHP 1.12: dot headers kept), patched (1.13: dropped), other (PHP-FPM keeping them), no_phpinfo."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("FRANKENPHP_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8", headers=()):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for name, value in headers:
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if MODE == "no_phpinfo" or self.path.split("?")[0] != "/phpinfo.php":
            self._send(404, "Not found")
            return
        rows = []
        for name, value in self.headers.items():
            if MODE == "patched" and ("." in name or "_" in name):
                continue
            key = "HTTP_" + name.upper().replace("-", "_").replace(".", "_")
            value = value.replace("<", "&lt;")
            rows.append("<tr><td class=\"e\">$_SERVER['%s']</td><td class=\"v\">%s</td></tr>" % (key, value))
        api = "FPM/FastCGI" if MODE == "other" else "FrankenPHP"
        self._send(200, "<table><tr><td class=\"e\">Server API </td><td class=\"v\">%s </td></tr>\n%s</table>"
                   % (api, "\n".join(rows)))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
