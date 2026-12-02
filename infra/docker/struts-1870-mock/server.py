#!/usr/bin/env python3
# Mock for CVE-2010-1870 (Apache Struts2 S2-005 — XWork ParametersInterceptor
# OGNL '#' protection bypass via # in parameter names).
# Detection target of OpenVAS NASL 2010/apache/gb_struts_s2-005_active.nasl.
#
# Both modes serve the struts2-blank HelloWorld action (GET and POST) at
# /struts2-blank/example/HelloWorld.action — the app is a precondition only.
#
# Vuln mode:    Struts 2.1.8.1 behaviour. Parameter names are OGNL: the mock
#               drops names the 2.1 filter rejects (raw ',', '#', ':', '=',
#               whitespace), decodes the \uXXXX escapes like the OGNL lexer and
#               applies the names in sorted order with state; only when the full
#               S2-005 chain is present (denyMethodExecution set to false, the
#               response writer obtained via the static
#               ServletActionContext.getResponse() after allowStaticMethodAccess
#               =true, or via #context[...HttpServletResponse]), runs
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
# STRUTS_1870_STATIC=off: a vulnerable build where setting
# allowStaticMethodAccess has no effect — only the #context writer variant works.
STATIC_SETTABLE = os.environ.get("STRUTS_1870_STATIC", "on") != "off"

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


# XWork 2.1 acceptedParamNames: no ',', '#', ':', '=' and no whitespace in the
# RAW name — the \u0023 escape is what slips '#' past it.
REJECTED_NAME = re.compile(r"[,#:=\s]")

STATIC_WRITER = "#w=@org.apache.struts2.ServletActionContext@getResponse().getWriter()"
CONTEXT_WRITER = "#w=#context['com.opensymphony.xwork2.dispatcher.HttpServletResponse'].getWriter()"


def _evaluate(params):
    """Emulate XWork 2.1 applying the S2-005 chain; return printed text or None.

    Parameters are applied one by one in TreeMap (sorted name) order, after the
    raw-name filter, with state carried from one name to the next — so a chain
    sent with a literal '#'/'=' or in the wrong order prints nothing, as on a
    real server.
    """
    static_on = deny_off = False
    writer = None
    for raw, value in sorted(params):
        if REJECTED_NAME.search(raw):
            continue
        n = _ognl_unescape(raw).replace("\\'", "'")
        if "#_memberAccess['allowStaticMethodAccess']" in n and value == "true" and STATIC_SETTABLE:
            static_on = True
        elif ("#context['xwork.MethodAccessor.denyMethodExecution']=#foo" in n
              and "#foo=new java.lang.Boolean('false')" in n):
            deny_off = True
        elif STATIC_WRITER in n and static_on and deny_off:
            writer = []
        elif CONTEXT_WRITER in n and deny_off:
            writer = []
        elif writer is not None and PRINTLN_RE.search(n):
            m = PRINTLN_RE.search(n)
            writer.append("NOCTIS%d\n" % (int(m.group(1)) * int(m.group(2))))
        elif writer is not None and "#w.close()" in n:
            return "".join(writer) or None
    return "".join(writer) if writer else None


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
        params = urllib.parse.parse_qsl(raw_query, keep_blank_values=True)
        names = [k for k, _ in params]
        if VULN_MODE:
            printed = _evaluate(params)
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
