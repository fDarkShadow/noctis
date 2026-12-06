#!/usr/bin/env python3
# Mock for Western Digital My Cloud — CVE-2017-17560, unauthenticated file
# upload through /web/jquery/uploader/multi_uploadify.php.
#
# Modes (WDMYCLOUD17560_MODE env):
#   vuln    — GET without parameters answers 302 `Location: ?status=1` (or,
#             when the Host header is not an IP literal, the 200 page with the
#             gethostbyaddr() warning that swallows the redirect). A multipart
#             POST stores each `Filedata[]` part under `folder`; files stored
#             in /var/www are served at /<name>. A served .php file is
#             "executed" only if it is exactly the feed's benign proof
#             (`<?php echo 'NOCTIS'.(A+B); @unlink(__FILE__); ?>`): the sum is
#             printed and the file is removed. Any other PHP → 500. No eval.
#   noexec  — same upload, but files in /var/www are served as plain text
#             (PHP not executed) → the feed's QoD 75 branch.
#   stub    — the GET signature only; uploads are ignored → QoD 70 fallback.
#   patched — fixed build: the script requires a session, answers 302
#             `Location: ?status=0` and stores nothing.
#
# No subprocess / eval / disk I/O: uploads live in an in-memory dict.
import ipaddress
import os
import re
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

MODE = os.environ.get("WDMYCLOUD17560_MODE", "patched")
SCRIPT = "/web/jquery/uploader/multi_uploadify.php"
STORE = {}  # "/var/www/<name>" -> bytes
LOCK = threading.Lock()
PROOF = re.compile(rb"^<\?php echo 'NOCTIS'\.\((\d{1,9})\+(\d{1,9})\); @unlink\(__FILE__\); \?>$")
WARNING = (
    "<br />\n<b>Warning</b>:  gethostbyaddr(): Address is not a valid IPv4 or IPv6 address in "
    "<b>/var/www/web/jquery/uploader/multi_uploadify.php</b> on line <b>11</b><br />\n"
)


def host_is_ip(host):
    host = (host or "").strip()
    if host.startswith("["):
        host = host[1:].split("]", 1)[0]
    elif host.count(":") == 1:
        host = host.split(":", 1)[0]
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def multipart_files(ctype, body):
    """Yield (field name, filename, content) for each file part."""
    m = re.search(r'boundary="?([^";]+)"?', ctype or "")
    if not m:
        return
    delim = b"--" + m.group(1).encode()
    for part in body.split(delim)[1:]:
        if part.startswith(b"--"):
            break
        part = part.lstrip(b"\r\n")
        head, sep, content = part.partition(b"\r\n\r\n")
        if not sep:
            continue
        if content.endswith(b"\r\n"):
            content = content[:-2]
        disp = re.search(rb'name="([^"]*)"; filename="([^"]*)"', head)
        if disp:
            yield disp.group(1).decode("latin-1"), disp.group(2).decode("latin-1"), content


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", headers=None):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _script_reply(self):
        if MODE == "patched":
            self._send(302, "", headers={"Location": "?status=0"})
            return
        if host_is_ip(self.headers.get("Host")):
            self._send(302, "", headers={"Location": "?status=1"})
        else:
            self._send(200, WARNING)

    def do_GET(self):
        path = urlsplit(self.path).path
        if path == SCRIPT:
            self._script_reply()
            return
        key = "/var/www" + path
        with LOCK:
            content = STORE.get(key)
        if content is None or MODE == "patched":
            self._send(404, "Not found", "text/plain")
            return
        if MODE == "noexec" or not path.endswith(".php"):
            self._send(200, content, "text/plain")
            return
        m = PROOF.match(content)
        if not m:
            self._send(500, "Internal Server Error", "text/plain")
            return
        with LOCK:
            STORE.pop(key, None)  # @unlink(__FILE__)
        self._send(200, "NOCTIS%d" % (int(m.group(1)) + int(m.group(2))))

    def do_POST(self):
        url = urlsplit(self.path)
        if url.path != SCRIPT:
            self._send(404, "Not found", "text/plain")
            return
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length)
        folder = parse_qs(url.query).get("folder", [""])[0].rstrip("/")
        if MODE in ("vuln", "noexec") and folder:
            for field, fname, content in multipart_files(self.headers.get("Content-Type"), body):
                if field.startswith("Filedata") and fname and "/" not in fname:
                    with LOCK:
                        STORE[folder + "/" + fname] = content
        self._script_reply()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
