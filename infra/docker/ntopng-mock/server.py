#!/usr/bin/env python3
"""ntopng mock — Lua auth bypass by path-length truncation (CVE-2021-28073).

NTOPNG_PREFIX: server-side path prefix length (default 40; odd values exercise the single-byte pad)
NTOPNG_MODE:
  vuln      "/lua/<anything>X.lua.css" is a static-file URL (served without login)
            but the path is first copied to a 255-byte buffer behind a 40-byte
            document-root prefix: when the copy drops ".css" and what is left is a
            known Lua script, that script runs unauthenticated.
  blanket   honeypot-style responder: every /lua/ URL gets the find_prefs JSON
            (the absent-script control must suppress the finding)
  patched   the path is never truncated: padded URLs are plain missing .css files
            (404) and the real pages redirect to the login form
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote
from mocklib import serve

MODE = os.environ.get("NTOPNG_MODE", "patched")
PREFIX = int(os.environ.get("NTOPNG_PREFIX", "40"))           # server-side path prefix length (document root + "/scripts/lua/")
BUFFER = 254         # usable bytes of the 255-byte copy

FIND_PREFS = ('{"rc":0,"rc_str":"OK","rsp":{"results":[{"name":"Preferences",'
              '"tab":"preferences","page":"/lua/admin/prefs.lua"}]}}')
SCRIPTS = {
    "as_stats.lua": '{"rc":0,"rsp":[]}',
    "get_macs_data.lua": '{"rc":0,"rsp":[]}',
    "find_prefs.lua": FIND_PREFS,
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", extra=()):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for k, v in extra:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if not self.path.startswith("/lua/"):
            return self._send(404, "Not found")
        if MODE == "blanket":
            return self._send(200, FIND_PREFS, "application/json")
        if MODE == "vuln":
            rest = unquote(self.path[len("/lua/"):])
            copied = ("A" * PREFIX + rest)[:BUFFER]
            name = copied[PREFIX:]
            while name[:2] == "./" or name[:1] == "/":
                name = name[2:] if name[:2] == "./" else name[1:]
            if name in SCRIPTS and len(copied) == BUFFER and rest.endswith(".css"):
                return self._send(200, SCRIPTS[name], "application/json")
            return self._send(404, "Not found")
        if self.path.endswith(".lua"):
            return self._send(302, "", extra=[("Location", "/lua/login.lua")])
        self._send(404, "Not found")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
