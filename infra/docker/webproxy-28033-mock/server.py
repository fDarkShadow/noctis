#!/usr/bin/env python3
"""WebProxy (web_proxy.cgi) mock for CVE-2024-28033.

WEBPROXY_MODE: vuln (1.7.8, Unix shell), windows (1.7.9 under cmd.exe), patched (1.7.9 refusing the session id),
filtered (1.7.8 whose command probe gets an empty error page), other (another product).
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("WEBPROXY_MODE", "patched")
VERSION = {"vuln": "1.7.8", "filtered": "1.7.8", "windows": "1.7.9", "patched": "1.8.0"}.get(MODE, "")
ERROR = "<html><head><title>Error</title></head><body><pre>\nERROR\n\n\n%s\n</pre></body></html>"


def injected_seed(query):
    """Value printed by the emulated shell behind the two-argument open(), or "" when nothing ran."""
    sid = query.split(":")[0]
    if not sid.endswith("|"):
        return ""
    if MODE == "vuln":
        m = re.match(r"^[^;]*;echo\$\{IFS\}crypt_s=([0-9a-f]+)\$\(\((\d+)\+(\d+)\)\)\|$", sid)
        hexa = m.group(1) + str(int(m.group(2)) + int(m.group(3))) if m else ""
    elif MODE == "windows":
        m = re.match(r"^[^&]*&echo,crypt_s=([0-9a-f]+)\|$", sid)
        hexa = m.group(1) if m else ""
    else:
        return ""
    return bytes.fromhex(hexa).decode("latin-1")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", headers=()):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlsplit(self.path)
        if url.path != "/cgi-bin/web_proxy.cgi":
            return self._send(404, "Not found")
        if MODE == "other":
            return self._send(200, "<html><head><title>Web Proxy 1.7.8</title></head></html>")
        if not url.query:
            return self._send(200, f"<html><head><title>WebProxy Ver{VERSION}</title></head><body></body></html>")
        self._send(200, ERROR % injected_seed(url.query))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
