#!/usr/bin/env python3
"""NetDecision Traffic Grapher Server mock (CVE-2012-1466).

NetDecision's HTTP server (Server: NetDecision-HTTP-Server) answers a request
with an invalid HTTP version ("GET /default.nd HTTP/-1111111") by returning the
raw source of the script instead of executing it. A normal request gets the
rendered page.

Modes (NETDECISION_MODE):
  vuln     malformed request line -> default.nd source.
  patched  same server banner; the malformed request gets 400, a normal request
           the rendered page.
  catchall every request, valid or not, gets the script source (a front end that
           serves files verbatim; the feed's control must suppress it).
  other    not NetDecision: no Server banner, source markers served for the
           malformed request (proves the product gate).
"""
import os
import socketserver

from mocklib import serve

MODE = os.environ.get("NETDECISION_MODE", "patched")

SOURCE = (
    "<html><head><title>NetDecision Traffic Grapher Web Interface</title></head>\n"
    "<script>\n"
    "func PopulateProperty(name) { return GetNetDecisionSystemDir(ND_LOG_DIR) + name; }\n"
    "func PopulateInfo() { return PopulateProperty(\"info\"); }\n"
    "</script></html>\n"
)
RENDERED = "<html><head><title>NetDecision Traffic Grapher</title></head><body>Traffic</body></html>\n"


class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


class Handler(socketserver.StreamRequestHandler):
    timeout = 5

    def _reply(self, code, text, body):
        data = body.encode()
        head = f"HTTP/1.0 {code} {text}\r\n"
        if MODE != "other":
            head += "Server: NetDecision-HTTP-Server\r\n"
        head += f"Content-Type: text/html\r\nContent-Length: {len(data)}\r\nConnection: close\r\n\r\n"
        self.wfile.write(head.encode() + data)

    def handle(self):
        try:
            line = self.rfile.readline(4096).decode("latin-1").strip()
            while True:  # headers (or the extra CRLFs) up to the blank line
                h = self.rfile.readline(4096)
                if h in (b"\r\n", b"\n", b""):
                    break
        except OSError:
            return
        parts = line.split(" ")
        path = parts[1] if len(parts) > 1 else "/"
        version = parts[2] if len(parts) > 2 else ""
        valid = version in ("HTTP/1.0", "HTTP/1.1")
        if path != "/default.nd" and not path.startswith("/default.nd?"):
            self._reply(200 if path == "/" else 404, "OK" if path == "/" else "Not Found",
                        RENDERED if path == "/" else "Not found")
        elif MODE == "catchall" or (MODE in ("vuln", "other") and not valid):
            self._reply(200, "OK", SOURCE)
        elif valid:
            self._reply(200, "OK", RENDERED)
        else:
            self._reply(400, "Bad Request", "Bad request")
        self._drain()

    def _drain(self):
        # read the extra CRLFs still in flight so closing does not reset the connection
        try:
            self.request.settimeout(0.3)
            while self.request.recv(4096):
                pass
        except (OSError, ValueError):
            pass


if __name__ == "__main__":
    serve(Handler, Server)
