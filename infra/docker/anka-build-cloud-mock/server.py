#!/usr/bin/env python3
"""Anka Build Cloud Controller / Registry mock.

ANKA_MODE: vuln (1.42.0, traversal), patched (1.43.0, traversal refused), vuln_version
(1.42.0 status page only), catchall (same file and archive for any name), vuln_macos (Registry only, on macOS).
"""
import gzip
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("ANKA_MODE", "patched")
VERSION = "1.43.0-9f1c073a" if MODE == "patched" else "1.42.0-92735895"
MACOS = MODE == "vuln_macos"
LOG_APIS = ("/log",) if MACOS else ("/api/v1/registry/log", "/log")
EMPTY_DIRS = ("private/var/empty",) if MACOS else ("usr/local/games",)
LOG_FILE = "var/log/install" if MACOS else "var/log/dpkg"
LOG_LINE = ("2024-05-01 10:00:00-07 builder softwareupdated[123]: started" if MACOS
            else "2025-04-04 02:03:25 startup archives install")
# gzip of an empty tar stream
EMPTY_ARCHIVE = gzip.compress(b"\0" * 1024, mtime=0)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct, extra=None):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for name, value in (extra or {}).items():
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _not_found(self):
        self._send(404, "Not Found\n", "text/plain; charset=utf-8")

    def do_GET(self):
        url = urlsplit(self.path)
        service = parse_qs(url.query).get("service", [""])[0]
        if url.path == "/api/v1/status" and MODE not in ("catchall", "vuln_macos"):
            self._send(200, '{"status":"OK","message":"","body":{"status":"Running","version":"%s",'
                       '"registry_address":"http://anka-registry:8089","registry_status":"Running",'
                       '"license":"basic"}}\n' % VERSION, "application/json")
        elif url.path in LOG_APIS:
            readable = MODE == "catchall" or (MODE.startswith("vuln") and MODE != "vuln_version"
                                         and service.lstrip("./") == LOG_FILE)
            if not readable:
                return self._not_found()
            self._send(200, ": \nid: 1798315990\nevent: message\n"
                       "data: %s\n \n\n" % LOG_LINE, "text/event-stream")
        elif url.path in [api + "/archive" for api in LOG_APIS]:
            found = MODE == "catchall" or (MODE in ("vuln", "vuln_macos") and service.startswith("../")
                                           and service.lstrip("./") in EMPTY_DIRS)
            name = "usr/local/games" if MODE == "catchall" else service.lstrip("./")
            disposition = {"Content-Disposition": "attachment; filename=../../../../%s.tar.gz" % name}
            if found:
                return self._send(200, EMPTY_ARCHIVE, "application/octet-stream", disposition)
            self._send(500, '{"status":"FAIL","message":"Internal server error","body":null}\n',
                       "application/octet-stream", disposition)
        else:
            self._not_found()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
