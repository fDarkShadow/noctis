#!/usr/bin/env python3
# Volumio API and Socket.IO long-polling (vuln: 4.119, patched: 4.264).
# VOLUMIO_MODE=vuln_nocall keeps the old version but never runs the call; other = not Volumio.
# Nothing is executed: the vulnerable mode only fetches the URL given to curl.
import os
import json
import re
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("VOLUMIO_MODE", "patched")
CALL = ('"audio_interface/alsa_controller"', '"getDSPDACOptions"', '"Hifiberry DAC Plus"')


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if MODE == "other":
            self._send(200, "<html><title>Welcome</title></html>", "text/html")
        elif self.path == "/api/v1/getSystemVersion":
            version = "4.264" if MODE == "patched" else "4.119"
            self._send(200, json.dumps({"systemversion": version, "builddate": "", "variant": "volumio", "hardware": "pi"}), "application/json")
        elif self.path.startswith("/socket.io/?EIO=3&transport=polling"):
            hello = '0{"sid":"mocksid1234","upgrades":["websocket"],"pingInterval":25000,"pingTimeout":5000}'
            self._send(200, "%d:%s2:40" % (len(hello), hello))
        else:
            self._send(404, "Not found")

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length).decode("utf-8", "replace")
        if MODE == "other" or not self.path.startswith("/socket.io/") or "sid=mocksid1234" not in self.path:
            self._send(404, "Not found")
            return
        size, _, packet = body.partition(":")
        url = re.search(r"; curl -s -m 8 (http://[^;\s]+) >/dev/null 2>&1 & #", packet)
        if MODE == "vuln" and size == str(len(packet)) and url and all(n in packet for n in CALL):
            try:
                urllib.request.urlopen(url.group(1), timeout=5).read()
            except OSError:
                pass
        self._send(200, "ok")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
