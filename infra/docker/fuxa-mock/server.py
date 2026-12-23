#!/usr/bin/env python3
"""FUXA web editor mock (CVE-2025-69985, CVE-2026-13207, -25752, -25893, -25894, -25895, -25938, -25939, -43945, -43946, -43947, -72586), modelled on frangoteam/fuxa 1.2.9 / 1.2.11.

FUXA_MODE: vuln (security on, default JWT secret, Node-RED on), patched, open (vulnerable build, security off),
editor-only (login required for the editor alone),
nr-open (Node-RED settings public),
no-scripts (like vuln, empty script list) or other (same answers behind another product's page).
"""
import base64
import hashlib
import hmac
import json
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs

from mocklib import serve

MODE = os.environ.get("FUXA_MODE", "patched")
VULN = MODE in ("vuln", "open", "editor-only", "no-scripts")
SECRET = b"frangoteam751" if VULN else b"4f9c2b0d7a1e4c55a6f0d3b98e2c1a77"
SOCKETS = {}  # engine.io sid -> pending packets (CVE-2026-72586)
USERS = [{"username": "admin", "fullname": "Administrator Account", "password": "$2a$10$mockmockmockmock", "groups": -1}]


def b64(data):
    return base64.urlsafe_b64encode(data).decode().rstrip("=")


def sign(claims):
    head = b64(b'{"alg":"HS256","typ":"JWT"}')
    body = b64(json.dumps(claims, separators=(",", ":")).encode())
    return f"{head}.{body}." + b64(hmac.new(SECRET, f"{head}.{body}".encode(), hashlib.sha256).digest())


def claims_of(token):
    try:
        head, body, sig = token.split(".")
        if sig != b64(hmac.new(SECRET, f"{head}.{body}".encode(), hashlib.sha256).digest()):
            return None
        return json.loads(base64.urlsafe_b64decode(body + "=" * (-len(body) % 4)))
    except (ValueError, TypeError):
        return None


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json"):
        if not isinstance(body, str):
            body = json.dumps(body)
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _denied(self, message="Unauthorized!"):
        self._send(401, {"error": "unauthorized_error", "message": message})

    def _gated(self):
        """1.2.9 with Node-RED enabled: its guard sits in front of the whole server and only trusts the Referer."""
        return MODE in ("vuln", "no-scripts") and "/fuxa" not in self.headers.get("Referer", "")

    def _is_admin(self):
        if MODE == "open":
            return True
        claims = claims_of(self.headers.get("x-access-token", ""))
        return bool(claims) and (claims.get("id") == "admin" or claims.get("groups") == -1)

    def _socket_get(self, query):
        sid = parse_qs(query).get("sid", [""])[0]
        if not sid:
            sid = "mockSid%d" % len(SOCKETS)
            SOCKETS[sid] = []
            self._send(200, '0{"sid":"%s","upgrades":["websocket"],"pingInterval":25000}' % sid, "text/plain")
        else:
            queued, SOCKETS[sid] = SOCKETS.get(sid, []), []
            self._send(200, "\x1e".join(queued) or "6", "text/plain")

    def _socket_post(self, sid, raw):
        queue = SOCKETS.setdefault(sid, [])
        for packet in raw.split("\x1e"):
            if packet == "40":
                queue.append('40{"sid":"mockNamespace"}')
                continue
            if not packet.startswith("42"):
                continue
            name, message = json.loads(packet[2:])
            if name == "daq-query" and (VULN or MODE == "other"):
                result = {"gid": message["gid"], "result": [[]], "chunk": {"index": 1, "of": 1}}
                queue.append('42' + json.dumps(["daq-result", result], separators=(",", ":")))
        self._send(200, "ok", "text/plain")

    def do_GET(self):
        path, _, query = self.path.partition("?")
        if path == "/socket.io/" and not self._gated():
            self._socket_get(query)
        elif path == "/nodered/settings" and (MODE == "nr-open" or (MODE in ("vuln", "other") and "/socket.io" in query)):
            self._send(200, {"httpNodeRoot": "/dashboard", "version": "4.1.1"})
        elif self.path == "/api/project":
            project = {"version": "1.00", "scripts": [{"id": "s_mock-1", "name": "calc", "sync": False,
                                                       "parameters": [], "mode": "SERVER"}]}
            if MODE == "no-scripts":
                project["scripts"] = []
            self._send(200, json.dumps(project, separators=(",", ":")))
        elif self.path == "/api/settings":
            cfg = {"version": 1.4, "language": "en", "uiPort": 1881, "secureEnabled": MODE != "open"}
            if MODE == "editor-only":
                cfg["secureOnlyEditor"] = True
            if not VULN:
                cfg["editorSectionMessages"] = {"hideDevicePluginsNotice": False}
            self._send(200, cfg)
        elif self.path == "/plugins":
            if VULN:
                self._send(404, "<!DOCTYPE html><pre>Cannot GET /plugins</pre>", "text/html")
            else:
                self.send_response(301)
                self.send_header("Location", "/plugins/")
                self.send_header("Content-Length", "0")
                self.end_headers()
        elif self.path == "/plugins/":
            self._send(200, "<!doctype html><html><head><title>FUXA</title></head><body></body></html>", "text/html")
        elif self.path != "/nodered/settings" and self._gated():
            self._denied("Authentication required!")
        elif self.path == "/":
            title = "Dashboard" if MODE == "other" else "FUXA"
            self._send(200, f"<!doctype html><html><head><title>{title}</title></head><body></body></html>", "text/html")
        elif self.path == "/api/users":
            if self._is_admin():
                self._send(200, USERS)
            else:
                self._denied()
        elif path == "/api/getTagValue":
            m = re.search(r"ids=%5B%22([A-Za-z0-9]+)%22%5D", query)
            if not (VULN or MODE == "other"):
                self._denied()
            elif m and "sourceScriptName=" in query:
                self._send(200, json.dumps([{"id": m[1], "value": None}], separators=(",", ":")))
            else:
                self._send(400, {"error": "error"})
        elif self.path == "/nodered/settings":
            if VULN and "/fuxa" in self.headers.get("Referer", ""):
                self._send(200, {"httpNodeRoot": "/", "version": "4.1.1"})
            else:
                self._denied("Authentication required!")
        else:
            self._send(404, {"error": "not_found"})

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length)
        path, _, query = self.path.partition("?")
        if path == "/socket.io/" and not self._gated():
            self._socket_post(parse_qs(query).get("sid", [""])[0], raw.decode(errors="replace"))
            return
        try:
            payload = json.loads(raw or b"{}")
        except ValueError:
            payload = {}
        if self._gated():
            self._denied("Authentication required!")
        elif self.path == "/api/heartbeat":
            if MODE == "open":
                self._send(200, "", "text/plain")
                return
            user = json.loads(self.headers.get("x-auth-user") or "null")
            if VULN and payload.get("params") and user is None:
                # <= 1.2.9 refreshes only from x-auth-user: without it the reply is empty (CVE-2026-25752 marker).
                self._send(200, "", "text/plain")
                return
            if VULN and payload.get("params") and user and user.get("groups") == "guest":
                token = sign({"id": user.get("user"), "groups": user.get("groups")})
            else:
                token = sign({"id": "guest", "groups": ["guest"]})
            self._send(200, {"message": "tokenRefresh", "token": token})
        elif self.path == "/api/scheduler":
            # 1.2.11 refuses guests when security is on; older builds go straight to body validation.
            if not VULN and not self._is_admin():
                self._denied()
            else:
                self._send(400, {"error": "Missing scheduler id or data in request body"})
        elif self.path == "/api/runscript":
            script = (payload.get("params") or {}).get("script") or {}
            m = re.fullmatch(r'return "NOCTIS" \+ \((\d+) \* (\d+)\);', str(script.get("code")))
            if not (VULN or MODE == "other") or not script.get("test"):
                self._denied()
            elif MODE == "no-scripts" or script.get("id") != "s_mock-1" or not m:
                self._send(400, {"error": "unauthorized_error", "message": "Unauthorized!"})
            else:
                self._send(200, "NOCTIS%d" % (int(m[1]) * int(m[2])))
        elif self.path == "/api/upload":
            resource = payload.get("resource") or {}
            if not VULN:
                self._denied()
            elif not isinstance(resource.get("data"), str):
                self._send(400, {"error": "ERR_INVALID_ARG_TYPE",
                                 "message": 'The "data" argument must be of type string'})
            else:
                self._send(200, {"location": "/_images/" + str(resource.get("name"))})
        else:
            self._send(404, {"error": "not_found"})


if __name__ == "__main__":
    serve(Handler, HTTPServer)
