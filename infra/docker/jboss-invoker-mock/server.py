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
# Patched mode (invoker secured with a security-constraint on every method):
#   * any method on either servlet -> 401 + WWW-Authenticate, the body is never read as an
#     object stream and nothing is echoed.
import os
import struct
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN_MODE = os.environ.get("JBOSS_INVOKER_MODE", "patched") == "vuln"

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
            if VULN_MODE:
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
            if VULN_MODE:
                self._invoke(body)
            else:
                self._unauthorized()
        else:
            self._send(404, "<html><body>Not Found</body></html>", ct="text/html")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
