#!/usr/bin/env python3
# Mock for ZeroShell <= 1.0beta11 — CVE-2009-0545
# unauthenticated OS command injection in /cgi-bin/kerbynet via the `type`
# parameter of Section=NoAuthREQ&Action=x509List.
#
# Modes (ZEROSHELL_MODE env):
#   vuln    — the kerbynet shell script builds `x509list "<type>"`; the decoded
#             `type` value is handed to a tiny shell simulator: double quotes
#             are dropped, `;` separates commands, $() and backticks are
#             substituted, and only two inert commands are honoured: `echo`
#             and `expr <int> + <int>` (their output is written into the page, as the
#             vulnerable CGI does)
#             and `wget <http-url>` (fetches the URL, discards the body — this
#             is the OOB callback; $() in the URL is collapsed first, like a
#             real shell). Nothing else runs.
#   blind   — same as vuln, but command output is NOT put in the page. Only the
#             wget callback proves it.
#   patched — `type` is never evaluated; an empty x509 list page is returned.
#   reflect — a "cheating" server that echoes the RAW `type` value back without
#             shell evaluation. Proves the feed keys on genuine execution, not
#             on reflection.
#   strip_reflect — reflects the `type` value after stripping quotes and shell
#             metacharacters (a sanitising error/search page). Must stay clean.
#
# No subprocess / os.system / exec / eval / file I/O.
import os
import re
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

MODE = os.environ.get("ZEROSHELL_MODE", "patched")
EXEC_MODE = MODE in ("vuln", "blind")

INDEX_PAGE = (
    "<html><head><title>ZeroShell</title></head><body>\n"
    "<frameset><frame src=\"/cgi-bin/kerbynet?Section=NoAuthREQ&Action=Render&Object=Login\">"
    "</frameset>\n</body></html>\n"
)
X509_LIST = (
    "<html><head><title>ZeroShell X509 List</title></head><body>\n"
    "<table class=\"x509\"></table>\n</body></html>\n"
)


def _run_cmd(cmd):
    """Evaluate one (substitution-resolved) command. Only `echo` produces
    output; `wget <url>` fetches the URL (OOB callback) and outputs nothing."""
    cmd = cmd.strip()
    if cmd == "echo" or cmd.startswith("echo "):
        return cmd[4:].strip()
    m = re.fullmatch(r"expr\s+(\d+)\s+\+\s+(\d+)", cmd)
    if m:
        return str(int(m.group(1)) + int(m.group(2)))
    if cmd.startswith("wget "):
        m = re.search(r"http://[^\s\"']+", cmd)
        if m:
            try:
                urllib.request.urlopen(m.group(0), timeout=5).read()
            except Exception:
                pass
    return ""


def sh_subst(s):
    """Resolve $() then backticks, innermost first. $() collapses to ''."""
    guard = 0
    while guard < 100:
        m = re.search(r"\$\(([^()]*)\)", s)
        if not m:
            break
        s = s[: m.start()] + _run_cmd(sh_subst(m.group(1))) + s[m.end():]
        guard += 1
    while guard < 200:
        m = re.search(r"`([^`]*)`", s)
        if not m:
            break
        s = s[: m.start()] + _run_cmd(sh_subst(m.group(1))) + s[m.end():]
        guard += 1
    return s


def sh_run(type_value):
    """Simulate `x509list "<type>"` in the kerbynet script: the first segment
    is the legit command; every `;`-chained segment after it is a command."""
    line = 'x509list "%s"' % type_value
    out = []
    for segment in line.replace('"', "").split(";")[1:]:
        res = _run_cmd(sh_subst(segment))
        if res:
            out.append(res)
    return "\n".join(out)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        if url.path == "/":
            self._send(200, INDEX_PAGE)
            return
        if url.path != "/cgi-bin/kerbynet":
            self._send(404, "Not found", "text/plain")
            return

        params = parse_qs(url.query, keep_blank_values=True)
        section = params.get("Section", [""])[0]
        action = params.get("Action", [""])[0]
        type_value = params.get("type", [""])[0]
        if section != "NoAuthREQ" or action != "x509List":
            self._send(200, INDEX_PAGE)
            return

        if EXEC_MODE and type_value:
            out = sh_run(type_value)
            if MODE == "vuln" and out:
                self._send(200, X509_LIST.replace("</table>", "</table>\n" + out))
            else:
                self._send(200, X509_LIST)
        elif MODE == "reflect" and type_value:
            self._send(200, "<!-- type %s -->\n" % type_value + X509_LIST)
        elif MODE == "strip_reflect" and type_value:
            clean = re.sub(r"[^A-Za-z0-9 ]", "", type_value)
            self._send(200, "<!-- type %s -->\n" % clean + X509_LIST)
        else:
            self._send(200, X509_LIST)

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
