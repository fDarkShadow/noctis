#!/usr/bin/env python3
"""D-Link DNS-320 / DNS-325 cgi_sms_test command injection mock (no CVE).

DNSSMS_MODE:
  vuln     GET /cgi-bin/system_mgr.cgi?cmd=cgi_sms_test&command1=<cmd> runs <cmd> in a tiny shell simulator
           (echo with $((a+b)) arithmetic expansion) and returns its output in the page.
  patched  the request is rejected (403); command1 is never evaluated.
  reflect  a device that reflects the raw command1 value without evaluating it.
  strip    a device that reflects command1 with every "$(" ... ")" removed (no arithmetic done).
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("DNSSMS_MODE", "patched")


def run(cmd):
    """Evaluate `echo <text>` where text may hold $((a+b)); anything else prints nothing."""
    cmd = cmd.strip()
    if not cmd.startswith("echo"):
        return ""
    text = cmd[4:].strip()
    text = re.sub(r"\$\(\(\s*(\d+)\s*\+\s*(\d+)\s*\)\)", lambda m: str(int(m.group(1)) + int(m.group(2))), text)
    return text


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        parts = urlsplit(self.path)
        q = parse_qs(parts.query)
        if parts.path != "/cgi-bin/system_mgr.cgi" or q.get("cmd", [""])[0] != "cgi_sms_test":
            self._send(404, "<html><body>Not Found</body></html>")
            return
        cmd = q.get("command1", [""])[0]
        if MODE == "vuln":
            out = run(cmd)
        elif MODE == "reflect":
            out = cmd
        elif MODE == "strip":
            out = re.sub(r"\$\(.*?\)\)?", "", cmd)
        else:
            self._send(403, "<html><body>Forbidden</body></html>")
            return
        self._send(200, "<html><body><pre>%s</pre></body></html>" % out)

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
