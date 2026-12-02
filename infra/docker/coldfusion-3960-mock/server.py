#!/usr/bin/env python3
"""Adobe BlazeDS / ColdFusion flex2gateway mock — CVE-2009-3960 (APSB10-05) XXE.

BLAZEDS_MODE:
  vuln       — the AMFX request's DOCTYPE external entities are resolved and the
               expanded messageId is echoed back as the correlationId of the
               acknowledgement (in-band file read; canned /etc/passwd).
  vuln_windows — as vuln, but the host is Windows: /etc/passwd does not exist,
               /windows/win.ini does (canned) — exercises the feed's win.ini branch.
  vuln_blind — entities are resolved (an http:// SYSTEM id is fetched, i.e. the
               XXE/SSRF primitive) but the reply is a generic fault that echoes
               nothing — exercises the feed's OOB branch.
  patched    — DOCTYPE rejected (APSB10-05 fix): fault echoing the raw request
               body verbatim, never the expanded entity, never a fetch.

Only the ColdFusion /flex2gateway/* channel is served, so the feed has to walk
its URL list past /flex2gateway/ to reach /flex2gateway/http.
"""
import os
import re
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("BLAZEDS_MODE", "patched")

FAKE_WININI = (
    "; for 16-bit app support\r\n[fonts]\r\n[extensions]\r\n[mci extensions]\r\n[files]\r\n"
)

FAKE_PASSWD = (
    "root:x:0:0:root:/root:/bin/bash\n"
    "daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
    "nobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin\n"
)

ENTITY_RE = re.compile(r'<!ENTITY\s+(\w+)\s+SYSTEM\s+"([^"]*)"\s*>')
# AMFX (XML) is parsed by the HTTPEndpoint channel, not the binary AMF one.
CHANNEL_PATHS = ("/flex2gateway/http",)


def resolve(system_id):
    """Resolve an external entity like a vulnerable Xerces would."""
    if system_id.startswith(("http://", "https://")):
        try:
            urllib.request.urlopen(system_id, timeout=5).read()
        except Exception:
            pass
        return ""
    path = system_id[len("file://"):] if system_id.startswith("file://") else system_id
    if MODE == "vuln_windows":
        if path.lower() in ("/windows/win.ini", "c:/windows/win.ini", "/c:/windows/win.ini"):
            return FAKE_WININI
    elif path == "/etc/passwd":
        return FAKE_PASSWD
    raise FileNotFoundError(path)


def amfx(msg_type, correlation, extra=""):
    return (
        '<?xml version="1.0" encoding="utf-8"?>'
        '<amfx ver="3" xmlns="http://www.macromedia.com/2005/amfx"><body targetUri="/1/onResult">'
        '<object type="flex.messaging.messages.%s"><traits>'
        "<string>correlationId</string><string>body</string></traits>"
        "<string>%s</string>%s</object></body></amfx>" % (msg_type, correlation, extra)
    )


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="application/x-amf"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _body(self):
        n = int(self.headers.get("Content-Length") or 0)
        return self.rfile.read(n).decode("utf-8", "replace") if n else ""

    def do_GET(self):
        if self.path == "/":
            self._send(200, "<html><body>ColdFusion</body></html>", "text/html")
        elif self.path in CHANNEL_PATHS:
            # MessageBrokerServlet: GET without an AMF body is a 200 with an empty body.
            self._send(200, b"")
        else:
            self._send(404, "Not found", "text/plain")

    def do_POST(self):
        if self.path not in CHANNEL_PATHS:
            self._send(404, "Not found", "text/plain")
            return
        raw = self._body()
        if MODE == "patched":
            self._send(200, amfx("ErrorMessage", "",
                                 "<string>DOCTYPE is not allowed: %s</string>" % raw))
            return
        entities = {}
        try:
            for name, sysid in ENTITY_RE.findall(raw):
                entities[name] = resolve(sysid)
        except FileNotFoundError as e:
            self._send(200, amfx("ErrorMessage", "",
                                 "<string>java.io.FileNotFoundException: %s</string>" % e))
            return
        if MODE == "vuln_blind":
            self._send(200, amfx("ErrorMessage", "", "<string>Unknown CommandMessage</string>"))
            return
        # The messageId (a <string> referencing the entity) is echoed back as correlationId.
        expanded = re.sub(r"&(\w+);", lambda m: entities.get(m.group(1), ""), raw)
        ids = re.findall(r"<string>([^<]*)</string>\s*<int>5</int>", expanded, re.S)
        self._send(200, amfx("AcknowledgeMessage", ids[0] if ids else ""))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
