#!/usr/bin/env python3
"""Shared mock for three SQL injection probes. SQLI_MODE: vuln (the injected SQL is evaluated),
patched (value treated as data), slow (every page takes 5 s), stall (constant delay after the control), echo (reflects the request),
absent (404). Endpoints: /ad/addclick.php (id), /modules/forums/forum-thread.php (thread_id),
/profile_list (up_cast, s_mother, s_religion). SQLI_PREFIX moves them under a directory."""
import os
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("SQLI_MODE", "patched")
PREFIX = os.environ.get("SQLI_PREFIX", "")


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

    def _handle(self, form):
        url = urlsplit(self.path)
        params = {k: v[0] for k, v in {**parse_qs(url.query), **form}.items()}
        if MODE == "echo":
            return self._send(200, self.path + " " + " ".join(params.values()))
        if MODE == "absent" or not url.path.startswith(PREFIX + "/"):
            return self._send(404, "Not found")
        path = url.path[len(PREFIX):]
        if MODE == "slow":
            time.sleep(5)
        # fast first answer, then every delayed payload takes the same 6.5 s
        if MODE == "stall" and "SLEEP(0)" not in " ".join(params.values()):
            time.sleep(6.5)
        sleep = None
        if path == "/ad/addclick.php":
            sleep = re.fullmatch(r"\(SELECT -1 FROM \(SELECT SLEEP\((\d)\)\)x\)", params.get("id", ""))
        elif path == "/modules/forums/forum-thread.php" and self.command == "POST":
            sleep = re.fullmatch(r"0'XOR\(SELECT 0 FROM \(SELECT SLEEP\((\d)\)\)x\)XOR'Z", params.get("thread_id", ""))
        elif path == "/profile_list":
            for name in ("up_cast", "s_mother", "s_religion"):
                m = re.fullmatch(r"\(select updatexml\(1,concat\(0x7e,0x6e6f63746973,(\d+)\*(\d+),0x7e\),1\)\)",
                                 params.get(name, ""))
                if m and MODE == "vuln" and name == os.environ.get("SQLI_PARAM", name):
                    return self._send(200, "XPATH syntax error: '~noctis%d~'" % (int(m.group(1)) * int(m.group(2))))
            return self._send(200, "<html>profiles</html>")
        else:
            return self._send(404, "Not found")
        if sleep and MODE == "vuln":
            time.sleep(int(sleep.group(1)))
        self._send(200, "<html></html>")

    def do_GET(self):
        self._handle({})

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("latin-1")
        self._handle(parse_qs(raw))


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
