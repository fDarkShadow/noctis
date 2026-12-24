#!/usr/bin/env python3
"""Age Gate (CVE-2025-2505), File Away (CVE-2025-2512), MiniDVBLinux (CVE-2025-25038) and FortiSIEM phMonitor
(CVE-2025-25256) mock. MOCK_MODE: vuln, patched, other (unrelated site), endpoint-off (vulnerable Age Gate whose
REST route is closed), echo (MiniDVBLinux page that only reflects the request), drop (phMonitor that never answers a
pause command), stall (phMonitor that runs nothing but is 9 s late on a pause command). Nothing is executed: the shell behaviour is simulated."""
import json
import os
import re
import socket
import ssl
import struct
import threading
import time
import urllib.request
from html import escape
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("MOCK_MODE", "patched")
VULN = MODE in ("vuln", "endpoint-off", "drop")

AGE_README = "=== Age Gate ===\nContributors: philsbury\nStable tag: {}\n"
AWAY_README = "\ufeff=== File Away ===\nContributors: thomstark\nStable tag: {}\n"
FIELDS = ["d", "m", "y", "age"]


def ifs(value):
    return value.replace("${IFS}", " ")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain; charset=utf-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        if MODE == "other":
            return self._send(200, "<html><body><h1>Welcome</h1><pre>hello</pre></body></html>", "text/html")

        if url.path == "/" and query.get("rest_route") == ["/age-gate/v3/check"]:
            if MODE == "endpoint-off":
                return self._send(401, '{"code":"rest_forbidden"}', "application/json")
            lang = query.get("age_gate[lang]", ["en"])[0]
            esperanto = VULN and lang == "../lang/eo"
            text = "La kampo \u201c{}\u201d estas deviga" if esperanto else "The {} field is required"
            errors = {"age_gate." + f: text.format(f) for f in FIELDS}
            return self._send(200, json.dumps({"errors": errors, "status": False}), "application/json")

        if url.path == "/wp-content/plugins/age-gate/README.txt":
            return self._send(200, AGE_README.format("3.5.3" if VULN else "3.5.4"))
        if url.path == "/wp-content/plugins/file-away/readme.txt":
            return self._send(200, AWAY_README.format("3.9.9.0.1" if VULN else "3.9.9.1"))

        if url.path == "/" and query.get("site") == ["about"]:
            value = query.get("file", ["/boot/ABOUT"])[0]
            shown = "MLD 5.4"
            m = re.fullmatch(r"\$\(echo (NOCTIS)\$\(\((\d+)\*(\d+)\)\)\)", value)
            if MODE == "echo":
                shown = "unknown file " + value
            elif m and VULN:
                product = int(m.group(2)) * int(m.group(3))
                shown = "cat: can't open '%s%d': No such file or directory" % (m.group(1), product)
            elif m:
                shown = "cat: can't open '%s': No such file or directory" % value
            return self._send(200, "<html><body><pre>%s</pre></body></html>" % escape(shown, quote=False), "text/html")

        self._send(404, "Not found")


def phmonitor(conn):
    with conn:
        data = b""
        while len(data) < 16:
            chunk = conn.recv(4096)
            if not chunk:
                return
            data += chunk
        kind, length = struct.unpack("<II", data[:8])
        while len(data) < 16 + length:
            chunk = conn.recv(4096)
            if not chunk:
                return
            data += chunk
        found = re.search(rb"<archive_nfs_archive_dir>`(.*)`</archive_nfs_archive_dir>", data[16:], re.S)
        command = ifs(found.group(1).decode(errors="replace")) if found and kind == 90 else ""
        # Fixed builds reject a value that is not a disk path, without running it.
        if MODE in ("vuln", "drop"):
            pause = re.fullmatch(r"sleep (\d+)", command)
            if pause:
                if MODE == "drop" and int(pause.group(1)) > 0:
                    time.sleep(30)
                    return
                time.sleep(min(int(pause.group(1)), 30))
            elif command.startswith("curl http://"):
                try:
                    urllib.request.urlopen(command[5:], timeout=5).read()
                except OSError:
                    pass
        if MODE == "stall" and command != "sleep 0":
            time.sleep(9)
        conn.sendall(struct.pack("<IIII", 1, 0, 0, 0))


def serve_phmonitor():
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(os.environ.get("MOCK_CERT", "/certs/server.crt"), os.environ.get("MOCK_KEY", "/certs/server.key"))
    listener = socket.create_server(("0.0.0.0", int(os.environ.get("PHMON_PORT", "7900"))))

    def handle(raw):
        try:
            phmonitor(context.wrap_socket(raw, server_side=True))
        except OSError:
            pass

    while True:
        raw, _ = listener.accept()
        threading.Thread(target=handle, args=(raw,), daemon=True).start()


if __name__ == "__main__":
    if MODE != "other":
        threading.Thread(target=serve_phmonitor, daemon=True).start()
    serve(Handler, ThreadingHTTPServer)
