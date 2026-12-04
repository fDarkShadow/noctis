#!/usr/bin/env python3
# Mock for CVE-2012-0838 (Apache Struts2 S2-007 — OGNL evaluation of a value
# that fails type conversion), modelled on the Struts2 Showcase 2.2.3 /
# 2.2.3.1 field validators example.
#
# Real behaviour reproduced (xwork-core ConversionErrorInterceptor):
#   2.2.3   override expression = "'" + value + "'"   → evaluated as OGNL
#   2.2.3.1 override expression = "\"" + escapeJava(value) + "\""  → literal
# The input page re-renders the integer field as
#   <input type="text" name="integerValidatorField" value="<rendered>" id="..."/>
# with the rendered value HTML-escaped.
#
# Vuln mode:    a value '+(A*B)+' renders the product A*B; the S2-007 chain
#               (_memberAccess / denyMethodExecution / Runtime.exec("echo NOCTIS"+(C*D)))
#               renders "NOCTIS<C*D>\n" (Linux host: plain echo works). Any
#               other non-integer value is rendered raw.
#               STRUTS_0838_MODE=vuln_noexec evaluates the arithmetic but
#               blocks the exec chain (empty field).
#               STRUTS_0838_MODE=vuln_windows only runs the cmd /c variant.
# Patched mode: every value is rendered raw (HTML-escaped), never evaluated.
#
# STRUTS_BASE sets the context path ("/struts2-showcase" by default, "" for a
# Showcase deployed as ROOT).
import html
import os
import re
import urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("STRUTS_0838_MODE", "patched")
VULN_MODE = MODE in ("vuln", "vuln_noexec", "vuln_windows")
# vuln_noexec: OGNL is evaluated but method execution is blocked (hardened
# OGNL / filtered chain) — exercises the arithmetic-only QoD 75 branch.
NO_EXEC = MODE == "vuln_noexec"
# vuln_windows: a Windows host — Runtime.exec("echo …") fails (echo is a
# cmd.exe builtin), only "cmd /c echo …" runs.
WINDOWS = MODE == "vuln_windows"
BASE = os.environ.get("STRUTS_BASE", "/struts2-showcase")

FIELDS = [
    "requiredValidatorField", "requiredStringValidatorField",
    "integerValidatorField", "dateValidatorField", "emailValidatorField",
    "urlValidatorField", "stringLengthValidatorField", "regexValidatorField",
    "fieldExpressionValidatorField",
]

ARITH_RE = re.compile(r"^'\+\((\d+)\*(\d+)\)\+'$")
EXEC_RE = re.compile(
    r"^'\+\(#_memberAccess\[\"allowStaticMethodAccess\"\]=true,"
    r"#foo=new java\.lang\.Boolean\(\"false\"\),"
    r"#context\[\"xwork\.MethodAccessor\.denyMethodExecution\"\]=#foo,"
    r"@org\.apache\.commons\.io\.IOUtils@toString\(@java\.lang\.Runtime@getRuntime\(\)"
    r"\.exec\(\"echo NOCTIS\"\+\((\d+)\*(\d+)\)\)\.getInputStream\(\)\)\)\+'$"
)

LANDING = (
    "<html><head><title>Showcase</title></head><body>\n"
    "<h1>Struts Showcase</h1>\n<a href=\"showcase.action\">Showcase</a>\n"
    "</body></html>\n"
)


def render_integer(value):
    """What the re-rendered integer field holds for a failed conversion."""
    if VULN_MODE:
        m = ARITH_RE.match(value)
        if m:
            return str(int(m.group(1)) * int(m.group(2)))
        m = EXEC_RE.match(value)
        if m and not NO_EXEC and not WINDOWS:
            # Linux: Runtime.exec("echo NOCTIS<n>") output, trailing newline.
            return "NOCTIS%d\n" % (int(m.group(1)) * int(m.group(2)))
        m = EXEC_RE.match(value.replace('"cmd /c echo NOCTIS"', '"echo NOCTIS"'))
        if m and WINDOWS and '"cmd /c echo NOCTIS"' in value:
            return "NOCTIS%d\r\n" % (int(m.group(1)) * int(m.group(2)))
        # "cmd /c echo" does not exist on a Linux host: exec throws,
        # OGNL yields nothing → empty field.
        if "getRuntime" in value:
            return ""
    return value


def form_page(params):
    rows = []
    errors = []
    for name in FIELDS:
        v = params.get(name, "")
        if name == "integerValidatorField" and v and not re.fullmatch(r"-?\d+", v):
            errors.append("Invalid field value for field \"integerValidatorField\".")
            v = render_integer(v)
        rows.append(
            '<tr><td class="tdLabel"><label for="submitFieldValidatorsExamples_%s" '
            'class="label">%s:</label></td><td><input type="text" name="%s" value="%s" '
            'id="submitFieldValidatorsExamples_%s"/></td></tr>'
            % (name, name, name, html.escape(v, quote=True), name)
        )
    if not params.get("requiredValidatorField"):
        errors.append("You must enter a value for field.")
    errs = "".join("<li><span>%s</span></li>" % html.escape(e) for e in errors)
    return (
        "<html><head><title>Showcase - Validation - Field Validators Example</title></head>\n"
        "<body><h3>All Field Errors Will Appear Here</h3>\n"
        "<ul class=\"errorMessage\">%s</ul><hr/>\n"
        "<form id=\"submitFieldValidatorsExamples\" name=\"submitFieldValidatorsExamples\" "
        "action=\"%s/validation/submitFieldValidatorsExamples.action\" method=\"POST\">\n"
        "<table class=\"wwFormTable\">%s</table></form>\n"
        "<p>Struts Showcase</p></body></html>\n" % (errs, BASE, "\n".join(rows))
    )


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a): pass

    def _send(self, code, body, ct="text/html;charset=UTF-8"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _route(self, params):
        path = urllib.parse.urlsplit(self.path).path
        if path == BASE + "/showcase.action":
            self._send(200, LANDING)
        elif path == BASE + "/validation/submitFieldValidatorsExamples.action":
            self._send(200, form_page(params))
        else:
            self._send(404, "<html><body>Not Found</body></html>")

    def do_GET(self):
        q = urllib.parse.urlsplit(self.path).query
        self._route({k: v[0] for k, v in urllib.parse.parse_qs(q, keep_blank_values=True).items()})

    def do_POST(self):
        n = int(self.headers.get("Content-Length", 0) or 0)
        raw = self.rfile.read(n).decode("utf-8", "replace") if n else ""
        self._route({k: v[0] for k, v in urllib.parse.parse_qs(raw, keep_blank_values=True).items()})


if __name__ == "__main__":
    serve(Handler, HTTPServer)
