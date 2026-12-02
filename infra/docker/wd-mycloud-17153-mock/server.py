#!/usr/bin/env python3
"""WD My Cloud mock — CVE-2018-17153 (network_mgr.cgi cgi_get_ipv6 auth bypass).

vuln:    GET /cgi-bin/network_mgr.cgi?cmd=cgi_get_ipv6&flag=1 opens an admin
         session bound to the client IP (and answers 404, like the device).
         POST /cgi-bin/home_mgr.cgi cmd=2 then returns the admin-only system
         status XML when the cookie carries username=admin.
patched: cgi_get_ipv6 never opens a session; home_mgr.cgi stays denied (404).

Extra modes (inventory container_env), exercising the feed's other branches:
  open               home_mgr.cgi serves the status XML to everyone, no auth at
                     all -> the no-cookie control must keep the feed silent.
  session_preexisting an admin session is already bound to every client IP
                     (cookie accepted before cgi_get_ipv6) -> QoD 75 fallback.
"""
import os
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve  # provided by noctis/py-mock-base

MODE = os.environ.get("WD_MYCLOUD_MODE", "patched")
VULN_MODE = MODE == "vuln"
OPEN_MODE = MODE == "open"
PRESESSION_MODE = MODE == "session_preexisting"

_SESSIONS = set()  # client IPs holding an admin session
_LOCK = threading.Lock()

STATUS_XML = (
    "<config>"
    "<board_temperature>42</board_temperature>"
    "<fan>1</fan>"
    "<hd_status><disk><name>sda</name><healthy>good</healthy></disk></hd_status>"
    "<raidmode>raid1</raidmode>"
    "</config>"
)


def _cookies(header):
    out = {}
    for part in (header or "").split(";"):
        if "=" in part:
            k, v = part.split("=", 1)
            out[k.strip()] = v.strip()
    return out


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

    def _not_found(self):
        self._send(404, "<html><body><h1>404 Not Found</h1></body></html>")

    def do_GET(self):
        url = urlsplit(self.path)
        q = parse_qs(url.query)
        if url.path == "/cgi-bin/network_mgr.cgi":
            if (VULN_MODE and q.get("cmd") == ["cgi_get_ipv6"]
                    and q.get("flag") == ["1"]):
                with _LOCK:
                    _SESSIONS.add(self.client_address[0])
            # The device answers 404 here, session or not (NASL note).
            return self._not_found()
        if url.path == "/":
            return self._send(200, "<html><head><title>WD My Cloud</title></head></html>")
        return self._not_found()

    def do_POST(self):
        url = urlsplit(self.path)
        length = int(self.headers.get("Content-Length") or 0)
        form = parse_qs(self.rfile.read(length).decode(errors="replace"))
        if url.path == "/cgi-bin/home_mgr.cgi" and form.get("cmd") == ["2"]:
            user = _cookies(self.headers.get("Cookie")).get("username")
            if OPEN_MODE:
                return self._send(200, STATUS_XML, "text/xml")
            with _LOCK:
                has_session = self.client_address[0] in _SESSIONS
            if PRESESSION_MODE and user == "admin":
                return self._send(200, STATUS_XML, "text/xml")
            if VULN_MODE and user == "admin" and has_session:
                return self._send(200, STATUS_XML, "text/xml")
            return self._not_found()
        return self._not_found()


if __name__ == "__main__":
    serve(Handler, HTTPServer)  # HTTP:80 + HTTPS:443 (cert from the base image)
