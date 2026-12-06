#!/usr/bin/env python3
"""Mock Atlassian Confluence — CVE-2022-26134 OGNL injection in the URI.

A vulnerable Confluence (WebWork/XWork 1.x) evaluates an OGNL expression
written as `${...}` in the namespace part of the request path:
  GET /${<expr>}/   → 302 to the login page, after evaluating <expr>
This mock evaluates the two benign shapes the feed sends, nothing else:
  @com.opensymphony.webwork.ServletActionContext@getResponse()   (or, as the
  Class.forName("com.opensymphony.webwork.ServletActionContext")  feed sends
      .getMethod("getResponse",null).invoke(null,null)           it, reflectively)
      .setHeader("<name>",""+(<a>*<b>))         → response header <name>: a*b
                                                  (Java int arithmetic, wraps)
  (new java.net.URL("http","<host>",<port>,"/<path>")).openStream().close()
                                                → HTTP GET http://host:port/path
Every other path — and every path in patched mode — answers the same 302 to
the login page without evaluating anything, as a fixed Confluence (or any
SSO-fronted / redirect-everything server) does.

CONFLUENCE_MODE=vuln|patched
CONFLUENCE_BLIND=1 (vuln only): evaluates but drops the injected header (a
  proxy in front strips unknown headers) — only the OOB fetch proves it.
CONFLUENCE_CONTEXT=/confluence: deployed under a context path; the injection
  is only evaluated below it.
"""
import os
import re
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote

from mocklib import serve

VULN_MODE = os.environ.get("CONFLUENCE_MODE", "patched") == "vuln"
BLIND = os.environ.get("CONFLUENCE_BLIND", "") == "1"
CONTEXT = os.environ.get("CONFLUENCE_CONTEXT", "")

SET_HEADER = re.compile(
    r'(?:@com\.opensymphony\.webwork\.ServletActionContext@getResponse\(\)'
    r'|Class\.forName\("com\.opensymphony\.webwork\.ServletActionContext"\)'
    r'\.getMethod\("getResponse",null\)\.invoke\(null,null\))'
    r'\.setHeader\("([A-Za-z0-9_-]+)",""\+\((\d+)\*(\d+)\)\)'
)
OPEN_URL = re.compile(
    r'\(new java\.net\.URL\("(https?)","([^"]+)",(\d+),"(/[^"]*)"\)\)\.openStream\(\)'
)


def _java_int_mul(a, b):
    r = (a * b) & 0xFFFFFFFF
    return r - (1 << 32) if r >= (1 << 31) else r


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _redirect(self, extra_headers=()):
        self.send_response(302)
        self.send_header("Location", CONTEXT + "/login.action?os_destination=%2Findex.action")
        for k, v in extra_headers:
            self.send_header(k, v)
        self.send_header("Content-Type", "text/html;charset=UTF-8")
        self.send_header("Content-Length", "0")
        self.end_headers()

    def do_GET(self):
        path = unquote(self.path.split("?", 1)[0])
        headers = []
        if VULN_MODE and path.startswith(CONTEXT + "/${"):
            m = SET_HEADER.search(path)
            if m and not BLIND:
                headers.append((m.group(1), str(_java_int_mul(int(m.group(2)), int(m.group(3))))))
            u = OPEN_URL.search(path)
            if u:
                url = "%s://%s:%s%s" % (u.group(1), u.group(2), u.group(3), u.group(4))
                try:
                    urllib.request.urlopen(url, timeout=5).close()
                except Exception:
                    pass
        self._redirect(headers)

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
