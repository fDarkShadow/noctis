#!/usr/bin/env python3
"""GoCast HTTP API mock for CVE-2024-21855, CVE-2024-28892 and CVE-2024-29224.

GOCAST_MODE:
  vuln       open API; a command sent in nat or monitor connects back to the given host and port
  patched    the API sits behind an authenticating proxy (401)
  sanitised  open API that rejects a non tcp/udp protocol in nat and any exec monitor
  echo       every reply repeats the request line (must stay clean)
"""
import os
import re
import socket
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("GOCAST_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ctype="text/html"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        if MODE == "echo":
            return self._send(400, "Invalid request: " + self.path + " need app name specified\n", "text/plain")
        if MODE == "patched":
            return self._send(401, "Authorization Required")
        if url.path == "/unregister":
            if "name" not in query:
                return self._send(400, "Invalid request, need app name specified\n", "text/plain")
            return self._send(200, "")
        if url.path == "/register":
            monitor = query.get("monitor", [""])[0]
            # GoCast takes an exec monitor only as exactly "exec:<command>"
            nat = query.get("nat", [""])[0] or (monitor[5:] if monitor.startswith("exec:") and monitor.count(":") == 1 else "")
            if MODE == "sanitised":
                return self._send(400, "Invalid request: bad protocol\n", "text/plain")
            hit = re.search(r'/dev/tcp/([^/]+)/(\d+);printf "GET (/[0-9a-f-]+) ', nat)
            if hit:
                with socket.create_connection((hit.group(1), int(hit.group(2))), timeout=5) as conn:
                    conn.sendall(("GET %s HTTP/1.0\r\n\r\n" % hit.group(3)).encode())
            return self._send(200, "")
        return self._send(404, "404 page not found\n", "text/plain")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
