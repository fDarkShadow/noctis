#!/usr/bin/env python3
# NUUO NVR CVE-2025-1338 mock — unauthenticated command injection in
# /handle_config.php (print_file, `log` parameter). INERT: the "vulnerable"
# mode is a PURE STRING SIMULATION of `cat /mtd/block4/log/<log>` under a
# POSIX shell — `;` splits commands, and `echo` evaluates `$((a+b))` integer
# additions with a regex. There is NO subprocess / os.system / exec / eval /
# file I/O of any kind — nothing from the request is ever executed.
import os
import re
from urllib.parse import urlparse, parse_qs
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN_MODE = os.environ.get("NUUO_MODE", "patched") == "vuln"
LOG_DIR = "/mtd/block4/log/"
ARITH = re.compile(r"\$\(\(\s*(\d+)\s*\+\s*(\d+)\s*\)\)")


def simulate_echo(arg):
    """String model of `echo <arg>`: `$((a+b))` becomes the decimal sum."""
    return ARITH.sub(lambda m: str(int(m.group(1)) + int(m.group(2))), arg).strip()


def simulate_shell(log):
    """String model of the vulnerable `cat /mtd/block4/log/<log>` line."""
    segments = (LOG_DIR + log).split(";")
    out = ["cat: %s: Is a directory" % segments[0].strip()]
    for seg in segments[1:]:
        m = re.match(r"\s*echo\s+(.*)", seg)
        if m:
            out.append(simulate_echo(m.group(1)))
    return "\n".join(out) + "\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        parsed = urlparse(self.path)
        if parsed.path == "/handle_config.php":
            log = parse_qs(parsed.query).get("log", [""])[0]
            if VULN_MODE:
                self._send(200, "<pre>\n" + simulate_shell(log) + "</pre>\n")
            else:
                # Patched firmware: the file name is validated, never reaches a
                # shell, and is reflected verbatim in the error — a reflection
                # that must NOT be mistaken for execution.
                self._send(200, "<pre>\nlog file not found: %s%s\n</pre>\n" % (LOG_DIR, log))
        elif parsed.path == "/":
            self._send(200, "<html><head><title>NUUO NVRmini 2</title></head><body>Network Video Recorder Login</body></html>")
        else:
            self._send(404, "Not found")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
