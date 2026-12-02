#!/usr/bin/env python3
# Mock for CVE-2012-0874 / CVE-2013-4810 — JBoss AS HTTP invoker servlets
# (/invoker/EJBInvokerServlet, /invoker/JMXInvokerServlet) reachable without authentication.
#
# A real InvokerServlet reads the request body with ObjectInputStream.readObject() and, on
# ANY failure, serializes back a org.jboss.invocation.MarshalledValue wrapping an
# InvocationException with the original exception as cause
# (Content-Type application/x-java-serialized-object). The mock reproduces that contract:
#
# Vuln mode (JBOSS_INVOKER_MODE=vuln):
#   * GET  either servlet -> 200, MarshalledValue wrapping java.io.EOFException (empty body).
#   * POST either servlet -> the body is "deserialized" the way readObject() starts: if it
#     is a Java serialization stream (ac ed 00 05) whose first object is TC_OBJECT +
#     TC_CLASSDESC, the class name is resolved; any class outside the few the mock "knows"
#     fails with ClassNotFoundException(<class name>), which is serialized back. Anything
#     else -> StreamCorruptedException / EOFException. Nothing is ever instantiated.
#
# Other modes (see MODE below) open only one of the two methods.
#
# Patched mode (invoker secured with a security-constraint on every method):
#   * any method on either servlet -> 401 + WWW-Authenticate, the body is never read as an
#     object stream and nothing is echoed.
import os
import struct
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("JBOSS_INVOKER_MODE", "patched")
# vuln          — both GET and POST reach the invoker (default vulnerable install).
# exposed_only  — GET reaches the invoker, POST is blocked (exercises the QoD 75 branch).
# get_protected — security-constraint covers GET only; POST still reaches the invoker
#                 (verb-tampering style misconfiguration the NASL misses).
# patched       — every method requires authentication.
GET_OPEN = MODE in ("vuln", "exposed_only")
POST_OPEN = MODE in ("vuln", "get_protected")

INVOKER_PATHS = ("/invoker/EJBInvokerServlet", "/invoker/JMXInvokerServlet")
SER_MAGIC = b"\xac\xed\x00\x05"
KNOWN_CLASSES = ("org.jboss.invocation.MarshalledInvocation",)
JAVA_SER = "application/x-java-serialized-object"

HOME_PAGE = (
    "<html><head><title>Welcome to JBoss AS</title></head>"
    "<body><h1>Welcome to JBoss</h1><p>JBoss Application Server</p></body></html>"
)


def _jstr(s):
    """TC_STRING: 0x74 + u16 length + modified-UTF-8 bytes (ASCII here)."""
    b = s.encode("utf-8")
    return b"\x74" + struct.pack(">H", len(b)) + b


def _classdesc(name, uid=b"\x00\x00\x00\x00\x00\x00\x00\x01", flags=b"\x02"):
    b = name.encode("utf-8")
    return b"\x72" + struct.pack(">H", len(b)) + b + uid + flags + b"\x00\x00\x78"


def marshalled_exception(exc_class, message):
    """Approximate ObjectOutputStream output of
    MarshalledValue(InvocationException(<exc_class>(message))): the MarshalledValue holds
    the inner exception's own serialization stream as a byte[] (serializedForm)."""
    inner = SER_MAGIC
    inner += b"\x73" + _classdesc("org.jboss.invocation.InvocationException")
    inner += b"\x73" + _classdesc(exc_class)
    inner += b"\x70" if message is None else _jstr(message)
    inner += b"\x78\x70"
    out = SER_MAGIC
    out += b"\x73" + _classdesc("org.jboss.invocation.MarshalledValue", flags=b"\x0c")
    out += b"\x77" + struct.pack(">B", 8) + struct.pack(">ii", len(inner), hash(inner) & 0x7FFFFFFF)
    out += b"\x7a" + struct.pack(">I", len(inner)) + inner
    out += b"\x78"
    return out


def deserialize_first_class(body):
    """Mimic the first steps of readObject(): returns (exception class, message)."""
    if not body:
        return "java.io.EOFException", None
    if not body.startswith(SER_MAGIC):
        return "java.io.StreamCorruptedException", "invalid stream header"
    rest = body[4:]
    if len(rest) < 4 or rest[0] != 0x73 or rest[1] != 0x72:
        return "java.io.StreamCorruptedException", "invalid type code"
    (n,) = struct.unpack(">H", rest[2:4])
    if len(rest) < 4 + n:
        return "java.io.EOFException", None
    cls = rest[4:4 + n].decode("utf-8", "replace")
    # The rest of the class descriptor must be well-formed too (serialVersionUID, flags,
    # field count, TC_ENDBLOCKDATA, superclass desc), or readObject() fails before it
    # ever resolves the class. Fields are not supported by the mock (the probe has none).
    tail = rest[4 + n:]
    if len(tail) < 13:
        return "java.io.EOFException", None
    flags, nfields = tail[8], struct.unpack(">H", tail[9:11])[0]
    if not flags & 0x02 or nfields != 0 or tail[11] != 0x78 or tail[12] not in (0x70, 0x72):
        return "java.io.StreamCorruptedException", "invalid class descriptor"
    if cls in KNOWN_CLASSES:
        # A real MarshalledInvocation would be processed; the mock never does.
        return "java.io.EOFException", None
    return "java.lang.ClassNotFoundException", cls


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain", extra=None):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _path(self):
        return self.path.split("?", 1)[0].rstrip("/") or "/"

    def _unauthorized(self):
        self._send(
            401,
            "<html><body><h1>HTTP Status 401</h1>This request requires HTTP authentication.</body></html>",
            ct="text/html",
            extra={"WWW-Authenticate": 'Basic realm="JBoss HTTP Invoker"'},
        )

    def _invoke(self, body):
        exc, msg = deserialize_first_class(body)
        self._send(200, marshalled_exception(exc, msg), ct=JAVA_SER)

    def do_GET(self):
        path = self._path()
        if path in INVOKER_PATHS:
            if GET_OPEN:
                self._invoke(b"")
            else:
                self._unauthorized()
        elif path == "/":
            self._send(200, HOME_PAGE, ct="text/html")
        else:
            self._send(404, "<html><body>Not Found</body></html>", ct="text/html")

    def do_POST(self):
        path = self._path()
        length = int(self.headers.get("Content-Length", 0) or 0)
        body = self.rfile.read(length) if length else b""
        if path in INVOKER_PATHS:
            if POST_OPEN:
                self._invoke(body)
            else:
                self._unauthorized()
        else:
            self._send(404, "<html><body>Not Found</body></html>", ct="text/html")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
