#!/usr/bin/env python3
# Mock for CVE-2010-1870 (Apache Struts2 S2-005 — XWork ParametersInterceptor
# OGNL '#' protection bypass via # in parameter names).
# Detection target of OpenVAS NASL 2010/apache/gb_struts_s2-005_active.nasl.
#
# Both modes serve the struts2-blank HelloWorld action (GET and POST) at
# /struts2-blank/example/HelloWorld.action — the app is a precondition only.
#
# Vuln mode:    Struts 2.1.8.1 behaviour. Parameter names are OGNL: the mock
#               decodes the \uXXXX escapes like the OGNL lexer does and, only
#               when the full S2-005 chain is present (allowStaticMethodAccess
#               set to true, denyMethodExecution set to false, the response
#               writer obtained via ServletActionContext.getResponse()), runs
#               the println('NOCTIS'+(A*B)) expression: it COMPUTES A*B and
#               writes NOCTIS<product> to the response. A partial chain or a
#               plain request gets the ordinary page — so the TP proves the
#               whole payload matters.
# Patched mode: Struts 2.2.1+ behaviour. The rejected parameter names are
#               reflected back (as a devMode notice) but never evaluated, so the
#               raw payload, A and B are visible yet no computed product is —
#               proving the feed does not match a mere reflection.
import os
import re
import urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve  # provided by noctis/py-mock-base

VULN_MODE = os.environ.get("STRUTS_1870_MODE", "patched") == "vuln"

ACTION = "/struts2-blank/example/HelloWorld.action"

HELLO_BODY = (
    "<!DOCTYPE html>\n<html><head><title>Struts2 Blank - Hello World</title></head>\n"
    "<body><h2>Hello World!</h2>\n"
    "<p>Struts is up and running ...</p>\n"
)

PRINTLN_RE = re.compile(r"#w\.println\('NOCTIS'\+\((\d+)\*(\d+)\)\)")


def _ognl_unescape(name):
    """Decode \\uXXXX escapes as OGNL's JavaCharStream does."""
    return re.sub(r"\\u([0-9a-fA-F]{4})", lambda m: chr(int(m.group(1), 16)), name)


def _evaluate(names):
    """Emulate XWork 2.1 evaluating the S2-005 chain; return printed text or None."""
    decoded = [_ognl_unescape(n).replace("\\'", "'") for n in names]
    static_on = any("#_memberAccess['allowStaticMethodAccess']" in n for n in decoded)
    deny_off = any(
        "#context['xwork.MethodAccessor.denyMethodExecution']=#foo" in n
        and "#foo=new java.lang.Boolean('false')" in n
        for n in decoded
    )
    writer = any(
        "#w=@org.apache.struts2.ServletActionContext@getResponse().getWriter()" in n
        for n in decoded
    )
    if not (static_on and deny_off and writer):
        return None
    for n in decoded:
        m = PRINTLN_RE.search(n)
        if m:
            return "NOCTIS%d\n" % (int(m.group(1)) * int(m.group(2)))
    return None


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _handle(self, raw_query):
        names = [k for k, _ in urllib.parse.parse_qsl(raw_query, keep_blank_values=True)]
        if VULN_MODE:
            printed = _evaluate(names)
            if printed is not None:
                # #w.println(...) then #w.close(): only the printed line is sent.
                self._send(200, printed, "text/plain")
                return
            self._send(200, HELLO_BODY + "</body></html>\n")
            return
        # Patched: names failing the accepted pattern are reported, not evaluated.
        notice = "".join(
            "<!-- Parameter [%s] didn't match acceptedPattern -->\n" % n.replace("--", "- -")
            for n in names
        )
        self._send(200, HELLO_BODY + notice + "</body></html>\n")

    def do_GET(self):
        path, _, query = self.path.partition("?")
        if path == ACTION:
            self._handle(query)
        else:
            self._send(404, "Not found")

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        body = self.rfile.read(length).decode("utf-8", "replace") if length > 0 else ""
        path, _, query = self.path.partition("?")
        if path == ACTION:
            self._handle(query + ("&" if query and body else "") + body)
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)   # HTTP:80 + HTTPS:443 (cert from the base image)
