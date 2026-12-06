#!/usr/bin/env python3
"""Mock Atlassian Confluence — CVE-2023-22527 text-inline.vm OGNL injection.

POST /template/aui/text-inline.vm with a `label` that breaks out of the OGNL
string and calls
  #request.get('.KEY_velocity.struts2.context').internalGet('ognl')
        .findValue(#parameters.<p>[0],{})
makes a vulnerable Confluence evaluate parameter <p> as raw OGNL. This mock
evaluates the two benign shapes the feed sends, nothing else:
  @org.apache.struts2.ServletActionContext@getResponse()
      .setHeader('<name>',''+(<a>*<b>))        → response header <name>: a*b
                                                  (Java int arithmetic, wraps)
  (new java.net.URL('<url>')).openStream().close()  → HTTP GET <url> (OOB)
Quotes arrive as the OGNL escape \\u0027, as in the public exploit. The reply body
mimics the rendered template (`empty{name=…}`) in both modes; a patched
instance never evaluates anything. CONFLUENCE_BLIND=1 (vuln only) evaluates
but drops the header, so only the OOB fetch can prove it.
"""
import os
import re
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs

from mocklib import serve

VULN_MODE = os.environ.get("CONFLUENCE_MODE", "patched") == "vuln"
# CONFLUENCE_BLIND=1: still evaluates the OGNL but drops the injected header
# (a proxy in front strips unknown headers) — only the OOB branch can confirm.
BLIND = os.environ.get("CONFLUENCE_BLIND", "") == "1"
# CONFLUENCE_CONTEXT=/confluence: deployed under a context path, like many real
# installs — the template is then only served below it.
SINK = os.environ.get("CONFLUENCE_CONTEXT", "") + "/template/aui/text-inline.vm"

Q = r"(?:\\u0027|')"
BREAKOUT = re.compile(
    r"\.KEY_velocity\.struts2\.context" + Q + r"\)\.internalGet\(" + Q + r"ognl" + Q
    + r"\)\.findValue\(#parameters\.(\w+)\[0\]"
)
SET_HEADER = re.compile(
    r"@org\.apache\.struts2\.ServletActionContext@getResponse\(\)\.setHeader\("
    + Q + r"([A-Za-z0-9_-]+)" + Q + r"," + Q + Q + r"\+\((\d+)\*(\d+)\)\)"
)
OPEN_URL = re.compile(
    r"\(new java\.net\.URL\(" + Q + r"(https?://[^'\\]+)" + Q + r"\)\)\.openStream\(\)"
)

PAGE = (
    "\n<div class=\"field-group\">\n"
    "    <label>{label}</label>\n"
    "    empty{{name='label', value=''}}\n"
    "</div>\n"
)


def _java_int_mul(a, b):
    r = (a * b) & 0xFFFFFFFF
    return r - (1 << 32) if r >= (1 << 31) else r


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html;charset=UTF-8", extra=None):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _evaluate(self, expr):
        """Evaluate the injected OGNL shapes; return extra response headers."""
        m = SET_HEADER.search(expr)
        if m:
            return {m.group(1): str(_java_int_mul(int(m.group(2)), int(m.group(3))))}
        m = OPEN_URL.search(expr)
        if m:
            try:
                urllib.request.urlopen(m.group(1), timeout=5).close()
            except Exception:
                pass
        return {}

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0) or 0)
        raw = self.rfile.read(length).decode("utf-8", "replace") if length else ""
        path = self.path.split("?", 1)[0]
        if path != SINK:
            self._send(404, "Not Found", "text/plain")
            return
        params = parse_qs(raw, keep_blank_values=True)
        label = params.get("label", [""])[0]
        extra = {}
        if VULN_MODE:
            m = BREAKOUT.search(label)
            if m:
                extra = self._evaluate(params.get(m.group(1), [""])[0])
                if BLIND:
                    extra = {}
        self._send(200, PAGE.format(label="noctis" if extra else ""), extra=extra)

    def do_GET(self):
        if self.path.split("?", 1)[0] == SINK:
            self._send(200, PAGE.format(label=""))
        else:
            self._send(404, "Not Found", "text/plain")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
