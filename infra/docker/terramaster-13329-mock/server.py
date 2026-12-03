#!/usr/bin/env python3
# Mock for TerraMaster TOS <= 3.1.03 — CVE-2018-13354 unauthenticated OS
# command injection in /include/ajax/logtable.php via the `Event` POST field.
#
# Modes (TERRAMASTER_MODE env):
#   vuln    — the decoded `Event` value is spliced into a simulated shell
#             command line, so backticks (and $(...) / $((a+b))) are evaluated.
#             A tiny shell simulator honours only three inert commands, all in
#             memory:
#               echo <text> > /usr/www/<name>   -> stores <text> as /<name>
#               rm -f /usr/www/<name>           -> removes /<name>
#               curl|wget ... http://<url>      -> fetches the URL, discards
#                                                  the body (OOB callback)
#             Files "written" under /usr/www are then served by GET /<name>.
#   blind   — same as vuln, but the web root is not /usr/www (writes land
#             outside the served directory), so only the curl callback proves it.
#   patched — `Event` is never evaluated; logtable.php returns a JSON count and
#             unknown paths 404.
#   soft404 — patched, plus a catch-all that answers 200 for any unknown path
#             and echoes the requested path (generic soft-404 page). This is
#             the case where the NASL (any 200 on the read-back) reports a
#             false positive; the feed must not.
#   strip   — patched, but logtable.php echoes `Event` with every
#             non-alphanumeric character removed, and the catch-all serves it
#             back for any path. Proves the marker cannot come from reflection.
#
# No subprocess / os.system / exec / eval / disk I/O.
import os
import re
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

MODE = os.environ.get("TERRAMASTER_MODE", "patched")
EXEC_MODE = MODE in ("vuln", "blind")
WEBROOT = "/usr/www/" if MODE == "vuln" else "/var/tmp/"

FILES = {}  # served path ("/x.txt") -> content
LAST_EVENT = [""]

LOGIN_PAGE = (
    "<html><head><title>TOS</title></head><body>\n"
    "<div id=\"login\">TerraMaster TOS 3.1.03 - Sign in</div>\n</body></html>\n"
)


def _run_cmd(cmd):
    """Evaluate one substitution-resolved command; returns its stdout."""
    cmd = cmd.strip()
    m = re.match(r"echo\s+(.*?)\s*>\s*(\S+)$", cmd)
    if m:
        text, dest = m.group(1), m.group(2)
        if dest.startswith(WEBROOT) and "/" not in dest[len(WEBROOT):]:
            FILES["/" + dest[len(WEBROOT):]] = text + "\n"
        return ""
    if cmd == "echo" or cmd.startswith("echo "):
        return cmd[4:].strip()
    m = re.match(r"rm\s+(?:-f\s+)?(\S+)$", cmd)
    if m:
        dest = m.group(1)
        if dest.startswith(WEBROOT):
            FILES.pop("/" + dest[len(WEBROOT):], None)
        return ""
    if cmd.startswith("curl ") or cmd.startswith("wget "):
        u = re.search(r"http://\S+", cmd)
        if u:
            try:
                urllib.request.urlopen(u.group(0), timeout=5).read()
            except Exception:
                pass
    return ""


def sh_subst(s):
    """Resolve $((a+b)), then $(), then backticks, innermost first."""
    s = re.sub(r"\$\(\(\s*(\d+)\s*\+\s*(\d+)\s*\)\)",
               lambda m: str(int(m.group(1)) + int(m.group(2))), s)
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

    def _form(self):
        n = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(n).decode("latin-1") if n else ""
        return parse_qs(raw, keep_blank_values=True)

    def _logtable(self, form):
        event = form.get("Event", [""])[0]
        if EXEC_MODE and event:
            # logtable.php builds a shell command line around Event.
            sh_subst("grep " + event + " /var/log/access_syslog")
        if MODE == "strip":
            LAST_EVENT[0] = re.sub(r"[^A-Za-z0-9]", "", event)
            self._send(200, '{"total":"0","event":"%s"}' % LAST_EVENT[0], "application/json")
            return
        self._send(200, '{"total":"0"}', "application/json")

    def do_GET(self):
        url = urlsplit(self.path)
        if url.path == "/include/ajax/logtable.php":
            self._logtable(parse_qs(url.query, keep_blank_values=True))
        elif url.path in FILES:
            self._send(200, FILES[url.path], "text/plain")
        elif url.path in ("/", "/tos/index.php"):
            self._send(200, LOGIN_PAGE)
        elif MODE == "soft404":
            self._send(200, "<html><body>Page %s not found</body></html>" % url.path)
        elif MODE == "strip":
            self._send(200, "<html><body>%s %s</body></html>" % (url.path, LAST_EVENT[0]))
        else:
            self._send(404, "Not found", "text/plain")

    def do_POST(self):
        url = urlsplit(self.path)
        if url.path == "/include/ajax/logtable.php":
            self._logtable(self._form())
        else:
            self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
