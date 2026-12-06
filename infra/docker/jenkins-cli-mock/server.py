#!/usr/bin/env python3
"""Jenkins HTTP CLI mock (CVE-2024-23897).

Speaks the real two-request CLI transport (FullDuplexHttpService):
  - POST /cli?remoting=false, Side: download, Session: <uuid> — answered 200
    chunked with one 0x00 byte, then held open until the upload side of the
    same session arrives; the command's STDERR + EXIT frames are streamed on it.
  - POST /cli?remoting=false, Side: upload, Session: <uuid> — body carries the
    PlainCLIProtocol frames [len:4 BE][op:1][payload]; refused (404) when no
    download side is waiting for that session.

vuln (2.441): an "@/etc/passwd" argument is expanded (args4j @file) before the
permission check, so `who-am-i @/etc/passwd` answers
`ERROR: No argument is allowed: root:x:0:0:root:/root:/bin/bash`.
patched (2.442): no expansion; anonymous CLI access is refused.
"""
import os
import struct
import threading
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from mocklib import serve

VULN_MODE = os.environ.get("JENKINS_MODE", "patched") == "vuln"
VERSION = "2.441" if VULN_MODE else "2.442"

_FILES = {"/etc/passwd": ["root:x:0:0:root:/root:/bin/bash",
                          "daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin"]}

OP_ARG, OP_LOCALE, OP_ENCODING, OP_START, OP_EXIT, OP_STDERR = 0, 1, 2, 3, 4, 8

_lock = threading.Lock()
_sessions = {}  # uuid -> {"event": Event, "args": list | None}


def _frame(op, payload):
    return struct.pack(">IB", len(payload), op) + payload


def _parse_frames(data):
    """Return (args, started) from an upload body; None when malformed."""
    args, started, off = [], False, 0
    while off + 5 <= len(data):
        length, op = struct.unpack(">IB", data[off:off + 5])
        payload = data[off + 5:off + 5 + length]
        if len(payload) != length:
            return None
        off += 5 + length
        if op in (OP_ARG, OP_LOCALE, OP_ENCODING):
            if length < 2 or struct.unpack(">H", payload[:2])[0] != length - 2:
                return None
            if op == OP_ARG:
                args.append(payload[2:].decode("utf-8", "replace"))
        elif op == OP_START:
            started = True
            break
    return (args, started) if started else None


def _run(args):
    """Simulated CLI dispatch for an anonymous caller → (stderr text, exit code).

    Like Jenkins, the arguments are parsed (and, when vulnerable, @file-expanded)
    before the command's permission check.
    """
    if not args:
        return "ERROR: You must specify the command to run\n", 2
    if not VULN_MODE:
        # 2.442+: no @file expansion; anonymous CLI access is refused.
        return "ERROR: You must authenticate to access this Jenkins.\n", 6
    cmd, rest = args[0], args[1:]
    expanded = []
    for a in rest:
        if a.startswith("@") and a[1:] in _FILES:
            expanded.extend(_FILES[a[1:]])
        else:
            expanded.append(a)
    if cmd == "who-am-i":
        if expanded:
            return f"ERROR: No argument is allowed: {expanded[0]}\n", 2
        return "Authenticated as: anonymous\nAuthorities:\n  anonymous\n", 0
    if cmd == "connect-node":
        return "ERROR: anonymous is missing the Overall/Read permission\n", 6
    return f"ERROR: No such command {cmd}\n", 255


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/plain"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Jenkins", VERSION)
        self.end_headers()
        self.wfile.write(body)

    def _chunk(self, data):
        self.wfile.write(b"%x\r\n" % len(data) + data + b"\r\n")
        self.wfile.flush()

    def _read_body(self):
        if self.headers.get("Transfer-Encoding", "").lower() == "chunked":
            out = b""
            while True:
                size = int(self.rfile.readline().strip().split(b";")[0] or b"0", 16)
                if size == 0:
                    self.rfile.readline()
                    return out
                out += self.rfile.read(size)
                self.rfile.readline()
        n = int(self.headers.get("Content-Length", 0) or 0)
        return self.rfile.read(n) if n else b""

    def _download(self, sid):
        sess = {"event": threading.Event(), "args": None}
        with _lock:
            _sessions[sid] = sess
        self.send_response(200)
        self.send_header("Content-Type", "application/octet-stream")
        self.send_header("Transfer-Encoding", "chunked")
        self.send_header("X-Jenkins", VERSION)
        self.end_headers()
        self._chunk(b"\x00")
        got = sess["event"].wait(15)
        with _lock:
            _sessions.pop(sid, None)
        if got:
            err, code = _run(sess["args"])
            self._chunk(_frame(OP_STDERR, err.encode()))
            self._chunk(_frame(OP_EXIT, struct.pack(">i", code)))
        self.wfile.write(b"0\r\n\r\n")
        self.wfile.flush()
        self.close_connection = True

    def _upload(self, sid, body):
        with _lock:
            sess = _sessions.get(sid)
        if sess is None:
            self._send(404, "No download side for this session")
            return
        parsed = _parse_frames(body)
        if parsed is None:
            self._send(400, "Malformed CLI frames")
            return
        sess["args"] = parsed[0]
        sess["event"].set()
        self._send(200, b"", "application/octet-stream")

    def do_POST(self):
        body = self._read_body()
        if not self.path.startswith("/cli"):
            self._send(404, "Not found")
            return
        try:
            sid = str(uuid.UUID(self.headers.get("Session", "")))
        except ValueError:
            self._send(400, "Invalid Session header")
            return
        side = self.headers.get("Side", "")
        if side == "download":
            self._download(sid)
        elif side == "upload":
            self._upload(sid, body)
        else:
            self._send(400, "Missing Side header")

    def do_GET(self):
        if self.path.startswith("/api/json"):
            self._send(200, f'{{"_class":"hudson.model.Hudson","version":"{VERSION}"}}', "application/json")
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
