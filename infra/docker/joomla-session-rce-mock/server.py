#!/usr/bin/env python3
"""Joomla! 1.5.0 - 3.4.5 session object injection RCE mock (CVE-2015-8562).

Emulates the database session handler of a vulnerable Joomla on MySQL:
  * request without a known session cookie -> new session; the raw User-Agent and
    X-Forwarded-For headers are stored in the serialized session row, and the row is
    truncated at the first 4-byte UTF-8 character (what MySQL's 3-byte `utf8` column does);
  * request with the session cookie -> the row is read back, the literal `\\0\\0\\0` is
    turned into the protected-property prefix, and a well-formed injected
    `}__x|O:21:"JDatabaseDriverMysqli"...SimplePie...assert` object at the very end of the
    truncated row runs its feed_url through assert().  Only the benign
    `print("<marker>".(A*B));exit` form is "executed" (output = marker + product).

Patched mode (Joomla 3.4.6+: the client browser/forwarded headers are no longer stored in
the session) keeps the same cookie/session behaviour but never evaluates anything.
"""
import os
import re
import secrets
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN_MODE = os.environ.get("JOOMLA_SESSION_RCE_MODE", "patched") == "vuln"
# Optional: emulate a front proxy that normalises User-Agent, so only the
# X-Forwarded-For vector reaches the session (exercises the feed's second branch).
UA_REWRITTEN = os.environ.get("JOOMLA_SESSION_RCE_UA_REWRITE", "") == "1"
COOKIE_NAME = "3f8b2a1c9d4e5f60718293a4b5c6d7e8"  # Joomla: md5-style session name

SESSIONS = {}
LOCK = threading.Lock()

HOME = (
    "<!DOCTYPE html>\n<html lang=\"en-gb\">\n<head>\n"
    "<meta name=\"generator\" content=\"Joomla! - Open Source Content Management\" />\n"
    "<title>Home</title>\n"
    "<script src=\"/media/jui/js/jquery.min.js\" type=\"text/javascript\"></script>\n"
    "</head>\n<body class=\"site com_content view-featured\">\n"
    "<h1>Welcome to the Frontpage</h1>\n</body>\n</html>\n"
)

INJECTED = re.compile(
    r'\}__[A-Za-z0-9_]+\|O:21:"JDatabaseDriverMysqli":3:\{.*'
    r'O:17:"JSimplepieFactory":0:\{\}.*'
    r's:21:"\x00\*\x00disconnectHandlers";a:1:\{i:0;a:2:\{i:0;O:9:"SimplePie":5:\{.*'
    r's:8:"feed_url";s:(\d+):"(.*?)";.*'
    r's:19:"cache_name_function";s:6:"assert";.*'
    r'i:1;s:4:"init";\}\}s:13:"\x00\*\x00connection";b:1;\}$',
    re.S,
)
BENIGN = re.compile(r'^print\("([A-Za-z0-9]{1,16})"\.\((\d{1,6})\*(\d{1,6})\)\);exit;?$')


def mysql_utf8_truncate(raw: bytes) -> bytes:
    """MySQL `utf8` (3-byte) silently cuts the value at the first 4-byte sequence."""
    for i, byte in enumerate(raw):
        if byte >= 0xF0:
            return raw[:i]
    return raw


def php_s(value: str) -> str:
    return 's:%d:"%s";' % (len(value.encode("latin-1")), value)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8", cookie=None):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        if cookie:
            self.send_header("Set-Cookie", "%s=%s; path=/; HttpOnly" % (COOKIE_NAME, cookie))
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _session_id(self):
        m = re.search(r"(?:^|;\s*)%s=([0-9a-f]{26,32})" % COOKIE_NAME, self.headers.get("Cookie", ""))
        return m.group(1) if m else None

    def _store(self, sid):
        # http.server decodes header bytes as latin-1: re-encode to get the wire bytes.
        ua = self.headers.get("User-Agent", "")
        if UA_REWRITTEN:
            ua = "Mozilla/5.0 (compatible; normalised-by-proxy)"
        xff = self.headers.get("X-Forwarded-For")
        data = "__default|a:3:{" + php_s("session.counter") + "i:1;"
        data += php_s("session.client.browser") + php_s(ua)
        if xff is not None:
            data += php_s("session.client.forwarded") + php_s(xff)
        data += "}"
        raw = mysql_utf8_truncate(data.encode("latin-1", errors="replace"))
        with LOCK:
            SESSIONS[sid] = raw.decode("latin-1")

    def _execute(self, sid):
        with LOCK:
            row = SESSIONS.get(sid, "")
        row = row.replace("\\0\\0\\0", "\x00*\x00")  # JSessionStorageDatabase::read()
        m = INJECTED.search(row)
        if not m:
            return None
        length, code = int(m.group(1)), m.group(2)
        if len(code.encode("latin-1")) != length:
            return None  # unserialize() fails on a wrong string length
        b = BENIGN.match(code)
        if not b:
            return None
        return b.group(1) + str(int(b.group(2)) * int(b.group(3)))

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if path not in ("/", "/index.php"):
            self._send(404, "<html><body><h1>404 - Article not found</h1></body></html>")
            return
        sid = self._session_id()
        if sid is not None and sid in SESSIONS:
            if VULN_MODE:
                out = self._execute(sid)
                if out is not None:
                    # assert() ran the code (real PHP 5 wraps it as `return print(...)`, so the
                    # output is emitted alongside the page); the mock returns only the output.
                    self._send(200, out)
                    return
            self._send(200, HOME)
            return
        sid = secrets.token_hex(13)
        self._store(sid)
        self._send(200, HOME, cookie=sid)

    def do_HEAD(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
