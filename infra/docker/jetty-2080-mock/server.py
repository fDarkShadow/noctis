#!/usr/bin/env python3
"""Eclipse Jetty 9.2.3-9.2.8 "JetLeak" mock (CVE-2015-2080).

A header value carrying an illegal control character (0x00) makes Jetty's HttpParser
throw IllegalCharacter. In 9.2.3-9.2.8 (and 9.3.0 betas) its message is
    Illegal character 0x0 in state=HEADER_VALUE in '<BufferUtil.toDebugString(buffer)>'
and the message is sent back as the 400 reason phrase. toDebugString dumps the request
buffer: up to 32 bytes before the parse position, `<<<`, the unparsed bytes up to the
limit, `>>>`, then up to 32 bytes BETWEEN THE LIMIT AND THE CAPACITY - stale memory of
the pooled buffer left over from earlier requests (other users' cookies/headers). That
last part is the leak. 9.2.9 answers `400 Illegal character 0x0` and logs the detail.

vuln:    reproduces the 9.2.8 reason phrase byte for byte (appendDebugString, escaping,
         1024-char truncation, CR/LF -> '?'), over a buffer whose stale tail holds a
         previous request.
patched: the 9.2.9 reason phrase.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN_MODE = os.environ.get("JETTY2080_MODE", "patched") == "vuln"
VERSION = "9.2.8.v20150217" if VULN_MODE else "9.2.9.v20150224"
CAPACITY = 1024
STALE = (b"GET /app/account HTTP/1.1\r\nHost: shop.example\r\n"
         b"Cookie: JSESSIONID=1q2w3e4r5t6y7u8i9o0pNOCTISSTALE\r\n\r\n")


def _char(b):
    # org.eclipse.jetty.util.BufferUtil.appendContentChar (byte is signed in Java)
    if b == 0x5C:
        return "\\\\"
    if 0x20 <= b < 0x80:
        return chr(b)
    if b >= 0x80:  # negative Java byte: >= 32 is false -> hex escape
        return "\\x%02X" % b
    return {0x0D: "\\r", 0x0A: "\\n", 0x09: "\\t"}.get(b, "\\x%02X" % b)


def debug_string(buf, position, limit, capacity):
    # BufferUtil.appendDebugString (jetty-util 9.2.8)
    out = []
    i = 0
    while i < position:
        out.append(_char(buf[i]))
        if i == 16 and position > 32:
            out.append("...")
            i = position - 16
        i += 1
    out.append("<<<")
    i = position
    while i < limit:
        out.append(_char(buf[i]))
        if i == position + 16 and limit > position + 32:
            out.append("...")
            i = limit - 16
        i += 1
    out.append(">>>")
    i = limit
    while i < capacity:
        out.append(_char(buf[i]))
        if i == limit + 16 and capacity > limit + 32:
            out.append("...")
            i = capacity - 16
        i += 1
    return "".join(out)


class Handler(BaseHTTPRequestHandler):
    server_version = "Jetty(%s)" % VERSION
    sys_version = ""

    def log_message(self, *args):
        pass

    def _raw(self, status_line, body=b""):
        self.wfile.write(status_line.encode("latin-1") + b"\r\n"
                         + b"Content-Length: %d\r\n" % len(body)
                         + b"Connection: close\r\n"
                         + ("Server: Jetty(%s)\r\n\r\n" % VERSION).encode()
                         + body)
        self.close_connection = True

    def _request_bytes(self):
        hdr = "".join("%s: %s\r\n" % (k, v) for k, v in self.headers.items())
        return self.raw_requestline + hdr.encode("latin-1", "replace") + b"\r\n"

    def _handle(self):
        if any("\x00" in v for v in self.headers.values()):
            if not VULN_MODE:
                return self._raw("HTTP/1.1 400 Illegal character 0x0")
            req = self._request_bytes()
            nul = req.index(b"\x00")
            buf = bytearray(STALE * (CAPACITY // len(STALE) + 1))[:CAPACITY]
            buf[:len(req)] = req
            msg = "Illegal character 0x0 in state=HEADER_VALUE in '%s'" % debug_string(
                buf, nul + 1, len(req), CAPACITY)
            msg = msg[:1024].replace("\r", "?").replace("\n", "?")  # HttpGenerator.getReasonBytes
            return self._raw("HTTP/1.1 400 " + msg)
        body = b"<html><body><h2>Jetty</h2></body></html>"
        self.send_response(404 if self.path != "/" else 200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    do_GET = do_POST = _handle


if __name__ == "__main__":
    serve(Handler, HTTPServer)
