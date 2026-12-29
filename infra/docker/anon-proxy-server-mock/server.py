#!/usr/bin/env python3
# Anon Proxy Server diagnosis pages: 0.104 echoes $host raw, the fixed build escapes it.
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("ANONPROXY_MODE", "patched")

TITLES = {
    "/diagconnect.php": "Anon Proxy Server - diagnose connection",
    "/diagdns.php": "Anon Proxy Server - Check DNS",
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlsplit(self.path)
        host = parse_qs(url.query).get("host", [""])[0]
        path = url.path
        if MODE == "vuln_subdir" or MODE == "denied_root":
            path = path.removeprefix("/anon_proxy_server")
        if MODE == "vuln_subdir" and path == url.path:
            return self._send(404, "Not found")
        if MODE == "other":
            # echoes the parameter raw on any path, but is not the product
            return self._send(200, f'<html><title>Search</title><input value="{host}" /></html>')
        if path not in TITLES:
            return self._send(404, "Not found")
        if MODE == "denied_root":
            return self._send(403, "You don't have permission to access this resource.")
        value = host if MODE in ("vuln", "vuln_subdir") else html.escape(host)
        body = f"<html>\n<head>\n<title>{TITLES[path]}</title>\n</head>\n<body>\n"
        if path == "/diagconnect.php" and host:
            body += f"<table class='pps_table'><tr><th colspan='2'>Connection</th><tr><td colspan='2' class='largef'>{value}</td></table>\n"
        body += f"<form>Domain name: <input name='host' size='50' value=\"{value}\" /></form>\n</body>\n</html>\n"
        self._send(200, body)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
