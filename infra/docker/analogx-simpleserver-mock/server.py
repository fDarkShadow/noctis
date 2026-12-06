#!/usr/bin/env python3
"""AnalogX SimpleServer:WWW mock — CVE-2001-1586.

SimpleServer:WWW <= 1.13 checks a /cgi-bin/ request path for "../" before
decoding it, so %2E%2E%2F sequences walk out of cgi-bin and any program on the
disk runs; text after %20 is its command line and its output is returned.
Fixed in 1.15 (the decoded path is rejected).

Modes (SIMPLESERVER_MODE):
  vuln     — an encoded-traversal request to a Windows ping.exe answers with
             emulated ping output (`-n 1` honoured, default 4 echoes).
  patched  — 1.15: any traversal outside cgi-bin answers 404.

Nothing is executed: only ping.exe is emulated, from a static text.
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote

from mocklib import serve

VULN_MODE = os.environ.get("SIMPLESERVER_MODE", "patched") == "vuln"
SERVER = "SimpleServer:WWW/1.13" if VULN_MODE else "SimpleServer:WWW/1.15"

# Decoded /cgi-bin/../../<system dir>/ping.exe <args>, Windows paths are
# case-insensitive. The traversal must arrive percent-encoded (a literal
# "../" is caught by the vulnerable check too).
PING_RE = re.compile(
    r"^/cgi-bin/(?:\.\./)+(?:winnt/system32|windows/system32|windows)/ping\.exe(?: (.*))?$",
    re.IGNORECASE,
)


def ping_output(args):
    words = args.split()
    count = 4
    if "-n" in words:
        i = words.index("-n")
        if i + 1 < len(words) and words[i + 1].isdigit():
            count = int(words[i + 1])
    target = words[-1] if words else ""
    if target != "127.0.0.1":
        return "Ping request could not find host %s.\r\n" % target
    lines = ["", "Pinging 127.0.0.1 with 32 bytes of data:", ""]
    lines += ["Reply from 127.0.0.1: bytes=32 time<10ms TTL=128"] * count
    lines += [
        "",
        "Ping statistics for 127.0.0.1:",
        "    Packets: Sent = %d, Received = %d, Lost = 0 (0%% loss)," % (count, count),
        "Approximate round trip times in milli-seconds:",
        "    Minimum = 0ms, Maximum =  0ms, Average =  0ms",
    ]
    return "\r\n".join(lines) + "\r\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def version_string(self):
        return SERVER

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        raw = self.path.split("?", 1)[0]
        decoded = unquote(raw)
        if raw.lower().startswith("/cgi-bin/") and "../" not in raw:
            m = PING_RE.match(decoded)
            if VULN_MODE and m:
                self._send(200, ping_output(m.group(1) or ""), "text/plain")
                return
            if "../" in decoded:
                self._send(404, "<html><body><h1>404 Not Found</h1></body></html>")
                return
        if raw == "/":
            self._send(200, "<html><head><title>SimpleServer:WWW</title></head>"
                            "<body>SimpleServer:WWW is running.</body></html>")
            return
        self._send(404, "<html><body><h1>404 Not Found</h1></body></html>")

    def do_HEAD(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
