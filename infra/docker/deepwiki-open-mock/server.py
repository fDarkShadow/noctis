#!/usr/bin/env python3
"""deepwiki-open GET /local_repo/structure, /health, /codemap/file and WebSocket /ws/chat (CVE-2026-90946).

DEEPWIKI_MODE:    vuln (any directory is listed) | patched (authentication required)
DEEPWIKI_VARIANT: "" | catchall (every path returns the same listing / passwd) | other (not deepwiki-open)
"""
import base64
import hashlib
import json
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

VULN = os.environ.get("DEEPWIKI_MODE", "patched") == "vuln"
VARIANT = os.environ.get("DEEPWIKI_VARIANT", "")
DIRS = {"/etc": ["apt/sources.list", "hostname", "hosts", "passwd", "resolv.conf"]}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _json(self, code, obj):
        data = json.dumps(obj, separators=(",", ":")).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if (self.headers.get("Upgrade") or "").lower() == "websocket":
            return self._websocket()
        url = urlsplit(self.path)
        if url.path == "/health" and VARIANT != "other":
            return self._json(200, {"status": "healthy", "service": "deepwiki-api"})
        if url.path == "/codemap/file" and VARIANT != "other":
            return self._codemap(parse_qs(url.query))
        if url.path != "/local_repo/structure" or VARIANT == "other":
            return self._json(404, {"detail": "Not Found"})
        if VARIANT == "catchall":
            return self._json(200, {"file_tree": "\n".join(DIRS["/etc"]), "readme": ""})
        if not VULN:
            return self._json(401, {"detail": "Authorization code required"})
        path = parse_qs(url.query).get("path", [""])[0]
        if path not in DIRS:
            return self._json(404, {"error": "Directory not found: %s" % path})
        self._json(200, {"file_tree": "\n".join(DIRS[path]), "readme": ""})

    def _codemap(self, query):
        repo = query.get("repo_url", [""])[0]
        name = query.get("file_path", [""])[0]
        passwd = {"file_path": "etc/passwd", "content": "root:x:0:0:root:/root:/bin/bash\n"}
        if VARIANT == "catchall":
            return self._json(200, passwd)
        if not VULN:
            return self._json(400, {"detail": "Resolved path escapes the repository directory"})
        if repo == "/" and name == "etc/passwd":
            return self._json(200, passwd)
        self._json(404, {"detail": "File not found: %s" % name})

    def _websocket(self):
        """vuln answers a chat request as upstream does; patched rejects the local path; catchall upgrades any path."""
        if VARIANT == "other" or (VARIANT != "catchall" and self.path != "/ws/chat"):
            return self._json(403, {"detail": "Forbidden"})
        self.protocol_version = "HTTP/1.1"
        self.send_response(101)
        self.send_header("Upgrade", "websocket")
        self.send_header("Connection", "Upgrade")
        self.send_header("Sec-WebSocket-Accept", base64.b64encode(hashlib.sha1(
            (self.headers["Sec-WebSocket-Key"] + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest()).decode())
        self.end_headers()
        self.close_connection = True
        self.connection.settimeout(10)
        try:
            head = self.rfile.read(2)
            if len(head) < 2 or head[0] != 0x81 or head[1] & 0x7F >= 126:
                return
            mask = self.rfile.read(4)
            body = bytes(b ^ mask[i % 4] for i, b in enumerate(self.rfile.read(head[1] & 0x7F)))
            request = json.loads(body)
            errors = [] if "messages" in request else ["messages\n  Field required [type=missing]"]
            if not VULN:
                errors.append("repo_url\n  Value error, local repositories are not allowed [type=value_error]")
            text = "Error preparing retriever: %d validation error%s for ChatCompletionRequest\n%s" % (
                len(errors), "" if len(errors) == 1 else "s", "\n".join(errors))
            data = text.encode()
            size = bytes([len(data)]) if len(data) < 126 else b"\x7e" + len(data).to_bytes(2, "big")
            self.wfile.write(b"\x81" + size + data)
        except (OSError, ValueError):
            pass


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
