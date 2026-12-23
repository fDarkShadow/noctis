#!/usr/bin/env python3
"""Wekan mock: Meteor front page and the SockJS XHR transport of DDP (CVE-2026-30845 / CVE-2026-30846)."""
import json
import os
import urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("WEKAN_MODE", "patched")  # vuln | patched | other
WEBHOOKS = os.environ.get("WEKAN_WEBHOOKS", "one")  # one | none
# release tag commits of v8.33 and v8.34; "other" is an unrelated Meteor application
COMMIT = {"vuln": "8afdcd7a4c9e61edf07a18d413c6b85283db3336",
          "patched": "33e0c08adcc91c168a8825d55d1c5dc1aef935a4"}.get(MODE, "0123456789abcdef0123456789abcdef01234567")
SESSIONS = {}  # path prefix -> pending messages


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="application/javascript; charset=UTF-8"):
        body = body.encode()
        self.send_response(code)
        if code != 204:
            self.send_header("Content-Type", ct)
            self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if code != 204:
            self.wfile.write(body)

    def do_GET(self):
        if self.path != "/":
            return self._send(404, "Not found", "text/plain")
        config = urllib.parse.quote(json.dumps({"meteorRelease": "METEOR@2.16", "gitCommitHash": COMMIT},
                                               separators=(",", ":")), safe="")
        self._send(200, '<!DOCTYPE html>\n<html><head><script type="text/javascript">__meteor_runtime_config__ = '
                        'JSON.parse(decodeURIComponent("%s"))</script></head><body></body></html>' % config,
                   "text/html; charset=utf-8")

    def do_POST(self):
        data = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        parts = self.path.split("/")
        if len(parts) != 5 or parts[1] != "sockjs" or MODE == "other":
            return self._send(404, "Not found", "text/plain")
        session, verb = parts[3], parts[4]
        if verb == "xhr":
            if session not in SESSIONS:
                SESSIONS[session] = []
                return self._send(200, "o\n")
            queue, SESSIONS[session] = SESSIONS[session], []
            return self._send(200, "a" + json.dumps(queue, separators=(",", ":")) + "\n" if queue else "h\n")
        if verb == "xhr_send" and session in SESSIONS:
            # Meteor consumes a form-encoded body before SockJS sees it
            if "text/plain" not in (self.headers.get("Content-Type") or ""):
                return self._send(500, "Payload expected.", "text/plain")
            for raw in json.loads(data):
                self._ddp(SESSIONS[session], json.loads(raw))
            return self._send(204, "")
        self._send(404, "Not found", "text/plain")

    def _ddp(self, queue, msg):
        def push(obj): queue.append(json.dumps(obj, separators=(",", ":")))
        if msg.get("msg") == "connect":
            push({"msg": "connected", "session": "mockSession"})
        elif msg.get("msg") == "sub":
            if MODE == "vuln" and WEBHOOKS == "one" and msg.get("name") == "globalwebhooks":
                push({"msg": "added", "collection": "integrations", "id": "mockHook",
                      "fields": {"boardId": "_global", "type": "outgoing-webhooks",
                                 "url": "https://hooks.example.test/mock", "token": "mock-token", "enabled": True}})
            push({"msg": "ready", "subs": [msg.get("id")]})


if __name__ == "__main__":
    serve(Handler, HTTPServer)
