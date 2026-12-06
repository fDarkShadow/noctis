#!/usr/bin/env python3
"""Ruby WEBrick mock — CVE-2009-4492 (control characters written unescaped to the logs).

WEBrick before Ruby 1.8.6-p388 / 1.8.7-p249 / 1.9.1-p378 answers a malformed
Request-Line with a 400 page whose message, "bad Request-Line `<line>'.", is the
very string it writes to its error log. That message keeps the client's control
characters (ESC...) raw; the fix (AccessLog.escape) turns them into "\\e"-style
escapes. The page wrapper reproduces WEBrick 1.3.1's HTTPResponse#set_error.

WEBRICK_MODE:
  vuln      Ruby 1.8.7 2009-12-24 (p248) — raw control characters in the message
  patched   Ruby 1.8.7 2010-01-10 (p249) — escaped message
  backport  Ruby 1.8.7 2008-08-11 banner (distro build with the fix backported) — escaped
  modern    WEBrick 1.8.1 on Ruby 3.3.6 — raw page again: since Ruby 2.4.2 (CVE-2017-10784)
            the escaping moved into the logger (BasicLog#format), so the 400 page shows
            the raw byte while the log line is escaped — not vulnerable
  ruby26    WEBrick 1.4.2 on Ruby 2.6.10 — same as modern
  proxied   old vulnerable banner on normal requests, but a front proxy rejects the
            malformed line with its own 400 page (no WEBrick page to inspect)
  other     non-WEBrick server that echoes the raw line — product gate check
"""
import os
import re
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("WEBRICK_MODE", "patched")

SOFTWARE = {
    "vuln": "WEBrick/1.3.1 (Ruby/1.8.7/2009-12-24)",
    "patched": "WEBrick/1.3.1 (Ruby/1.8.7/2010-01-10)",
    "backport": "WEBrick/1.3.1 (Ruby/1.8.7/2008-08-11)",
    "modern": "WEBrick/1.8.1 (Ruby/3.3.6/2024-11-05)",
    "ruby26": "WEBrick/1.4.2 (Ruby/2.6.10/2022-04-12)",
    "proxied": "WEBrick/1.3.1 (Ruby/1.8.7/2009-06-12)",
    "other": "Apache/2.2.14 (Unix)",
}.get(MODE, "WEBrick/1.3.1 (Ruby/1.8.7/2010-01-10)")

RAW_MESSAGE = MODE in ("vuln", "other", "modern", "ruby26")
# Ruby 1.x status_line had no rstrip: "HTTP/1.1 400 Bad Request \r\n".
OLD_STATUS = MODE in ("vuln", "patched", "backport")

# WEBrick::HTTPRequest#read_request_line
REQUEST_LINE = re.compile(rb"^(\S+)\s+(\S+?)(?:\s+HTTP/(\d+\.\d+))?\r?\n", re.M | re.S)
CNTRL = re.compile(rb"[\x00-\x1f\x7f\\]+")
DUMP = {0x07: b"\\a", 0x08: b"\\b", 0x09: b"\\t", 0x0a: b"\\n", 0x0b: b"\\v",
        0x0c: b"\\f", 0x0d: b"\\r", 0x1b: b"\\e", 0x5c: b"\\\\"}


def ruby_escape(data):
    """AccessLog.escape: control characters and backslashes as String#dump writes them."""
    def dump(m):
        return b"".join(DUMP.get(c, b"\\%03o" % c) for c in m.group(0))
    return CNTRL.sub(dump, data)


def html_escape(data):
    """WEBrick::HTMLUtils.escape — only & \" > <."""
    return (data.replace(b"&", b"&amp;").replace(b'"', b"&quot;")
            .replace(b">", b"&gt;").replace(b"<", b"&lt;"))


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _write(self, status, headers, body):
        out = b"HTTP/1.1 " + status + b"\r\n"
        for k, v in headers:
            out += k + b": " + v + b"\r\n"
        out += b"Content-Length: " + str(len(body)).encode() + b"\r\n\r\n" + body
        self.wfile.write(out)
        self.wfile.flush()

    def _date(self):
        return datetime.now(timezone.utc).strftime("%a, %d %b %Y %H:%M:%S GMT").encode()

    def handle(self):
        try:
            line = self.rfile.readline(4096)
        except Exception:
            return
        if not line:
            return
        server = SOFTWARE.encode()
        if REQUEST_LINE.match(line):
            while True:  # drain the request headers
                h = self.rfile.readline(4096)
                if not h or h in (b"\r\n", b"\n"):
                    break
            body = b"<html><body>hello</body></html>\n"
            self._write(b"200 OK", [(b"Server", server), (b"Date", self._date()),
                                    (b"Content-Type", b"text/html"),
                                    (b"Connection", b"close")], body)
            return

        if MODE == "proxied":
            body = (b"<html>\r\n<head><title>400 Bad Request</title></head>\r\n<body>\r\n"
                    b"<center><h1>400 Bad Request</h1></center>\r\n<hr><center>nginx</center>\r\n"
                    b"</body>\r\n</html>\r\n")
            self._write(b"400 Bad Request", [(b"Server", b"nginx"), (b"Date", self._date()),
                                             (b"Content-Type", b"text/html"),
                                             (b"Connection", b"close")], body)
            return

        rl = re.sub(rb"\x0d?\x0a\Z", b"", line)
        if not RAW_MESSAGE:
            rl = ruby_escape(rl)
        message = b"bad Request-Line `" + rl + b"'."
        host, port = self.server.server_address[:2]
        body = (b'<!DOCTYPE HTML PUBLIC "-//W3C//DTD HTML 4.0//EN">\n<HTML>\n'
                b"  <HEAD><TITLE>Bad Request</TITLE></HEAD>\n  <BODY>\n"
                b"    <H1>Bad Request</H1>\n    " + html_escape(message) + b"\n    <HR>\n"
                b"    <ADDRESS>\n     " + html_escape(server) + b" at\n     "
                + b"localhost:" + str(port).encode() + b"\n    </ADDRESS>\n  </BODY>\n</HTML>\n")
        status = b"400 Bad Request " if OLD_STATUS else b"400 Bad Request"
        self._write(status, [(b"Server", server), (b"Date", self._date()),
                             (b"Content-Type", b"text/html"),
                             (b"Connection", b"close")], body)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
