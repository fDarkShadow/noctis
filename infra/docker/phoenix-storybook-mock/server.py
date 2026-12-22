#!/usr/bin/env python3
"""phoenix_storybook mock for CVE-2026-8467 (HEEx injection through the playground LiveView websocket).

PSB_MODE=vuln    evaluates the marker expression injected through psb-assign, as 1.0.x does
PSB_MODE=patched returns the attribute value as escaped text, as 1.1.0 does
PSB_SLOTS=1      the variation has slots: a self-closed component tag does not compile and the preview dies
"""
import html
import json
import os
import re
import struct
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from mocklib import serve

VULN = os.environ.get("PSB_MODE", "patched") == "vuln"
SLOTS = os.environ.get("PSB_SLOTS") == "1"
CSRF = "Bx8FY0YcIzQNAil6JQ44HAEfPy89GT0m6S1W"
ROOT_ID = "phx-GPOy77BedZPcFDSD"
CHILD_ID = "storybook_button-playground-preview"
EXPR = re.compile(r'"NOCTIS" <> Integer\.to_string\((\d+)\*(\d+)\) <> "END"')

PAGE = """<!DOCTYPE html><html lang="en" class="psb" phx-socket="/live"><head>
<meta content="%s" name="csrf-token">
<link rel="stylesheet" href="/storybook/assets/css/phoenix_storybook.css"></head><body>
<a href="/storybook"></a><a href="/storybook/button">Button</a>
<div id="%s" data-phx-main data-phx-session="SFMyNTY.root.sig" data-phx-static="SFMyNTY.static.sig"></div>
</body></html>""" % (CSRF, ROOT_ID)


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8", headers=()):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)
        self.close_connection = True

    def do_GET(self):
        path = self.path.split("?")[0]
        if path == "/storybook":
            self._send(302, "", headers=[("Location", "/storybook/button")])
        elif path == "/storybook/button":
            self._send(200, PAGE, headers=[("Set-Cookie", "_demo_key=SFMyNTY.cookie; path=/; HttpOnly")])
        elif path == "/live/websocket" and "upgrade" in self.headers.get("Connection", "").lower():
            self._websocket()
        else:
            self._send(404, "Not Found")

    def _frame(self, obj):
        data = json.dumps(obj, separators=(",", ":")).encode()
        head = bytes([0x81, len(data)]) if len(data) < 126 else b"\x81\x7e" + struct.pack(">H", len(data))
        self.wfile.write(head + data)
        self.wfile.flush()

    def _read(self):
        head = self.rfile.read(2)
        if len(head) < 2 or head[0] & 0x0F != 1:
            return None
        n = head[1] & 0x7F
        if n == 126:
            n = struct.unpack(">H", self.rfile.read(2))[0]
        mask = self.rfile.read(4) if head[1] & 0x80 else b"\0\0\0\0"
        data = self.rfile.read(n)
        return json.loads(bytes(b ^ mask[i % 4] for i, b in enumerate(data)))

    def _websocket(self):
        self.send_response(101)
        self.send_header("Upgrade", "websocket")
        self.send_header("Connection", "Upgrade")
        self.send_header("Sec-WebSocket-Accept", "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=")
        self.end_headers()
        self.wfile.flush()
        self.close_connection = True
        while True:
            try:
                msg = self._read()
            except (ValueError, OSError):
                return
            if msg is None:
                return
            join_ref, ref, topic, event, payload = msg
            if event == "phx_join" and topic == "lv:" + ROOT_ID:
                child = ('<div id="%s" data-phx-session="SFMyNTY.child.sig" data-phx-static="" '
                         'data-phx-parent-id="%s" style="width: 100%%">' % (CHILD_ID, ROOT_ID))
                select = ('<select id="variation-selection-form_variation_id" name="variation[variation_id]">'
                          '<option selected value="default">Default</option></select>')
                rendered = {"0": select, "1": child, "s": ["", ""]}
                self._frame([join_ref, ref, topic, "phx_reply", {"status": "ok", "response": {"rendered": rendered}}])
            elif event == "phx_join" and topic == "lv:" + CHILD_ID:
                self._frame([join_ref, ref, topic, "phx_reply", {"status": "ok", "response": {"rendered": {}}}])
            elif event == "event" and payload.get("event") == "psb-assign":
                value = str(payload.get("value", {}).get("noctis", ""))
                found = EXPR.search(value)
                # A tag left open cannot compile a self-closing template, a closed one cannot compile a slotted one.
                if VULN and found and (" />" in value) == SLOTS:
                    self._frame([join_ref, ref, topic, "phx_error", {}])
                    return
                if VULN and found:
                    out = "NOCTIS%dEND" % (int(found.group(1)) * int(found.group(2)))
                else:
                    out = html.escape(value)
                diff = {"1": {"1": out}}
                self._frame([join_ref, ref, topic, "phx_reply", {"status": "ok", "response": {"diff": diff}}])
            else:
                self._frame([join_ref, ref, topic, "phx_reply", {"status": "error", "response": {"reason": "unmatched topic"}}])


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
