#!/usr/bin/env python3
# Mock for TerraMaster TOS <= 4.1.24 — CVE-2020-15568 unauthenticated code
# injection in /include/exportUser.php (cla=application&func=_exec&opt=<cmd>).
#
# Modes (TERRAMASTER_MODE env):
#   vuln    — with type=3&cla=application&func=_exec, the decoded `opt` value
#             is handed to a tiny shell simulator (cwd /usr/www/include) that
#             substitutes $() / backticks and honours only inert commands,
#             all in memory:
#               echo <text> > <name>        -> stores <text> as /include/<name>
#               rm -f <name>                -> removes /include/<name>
#               curl|wget ... http://<url>  -> fetches the URL, discards the
#                                              body (OOB callback); `a || b`
#                                              runs b only if a "fails"
#             Files "written" are then served by GET /include/<name>.
#   blind   — same as vuln, but /usr/www/include is read-only: writes are
#             dropped, so only the curl callback proves the injection.
#   patched — TOS 4.1.29+: the class/method dispatch is gone, exportUser.php
#             returns an empty export and unknown paths 404.
#   soft404 — patched, plus a catch-all that answers 200 for any unknown path
#             and echoes the requested path and query (generic soft-404 page).
#             Proves the feed does not key on a reflected request.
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
WRITABLE = MODE == "vuln"
CWD = "/usr/www/include/"

FILES = {}  # served path ("/include/x.txt") -> content

LOGIN_PAGE = (
    "<html><head><title>TOS</title></head><body>\n"
    "<div id=\"login\">TerraMaster TOS 4.1.24 - Sign in</div>\n</body></html>\n"
)


def _served(dest):
    """Map a shell path to its served URL path, or None outside the cwd."""
    if dest.startswith(CWD):
        dest = dest[len(CWD):]
    if not dest or "/" in dest:
        return None
    return "/include/" + dest


def _run_cmd(cmd):
    """Evaluate one substitution-resolved simple command.
    Returns (stdout, success)."""
    cmd = cmd.strip()
    m = re.match(r"echo\s+(.*?)\s*>\s*(\S+)$", cmd)
    if m:
        path = _served(m.group(2))
        if WRITABLE and path:
            FILES[path] = m.group(1) + "\n"
            return "", True
        return "", False
    if cmd == "echo" or cmd.startswith("echo "):
        return cmd[4:].strip(), True
    m = re.match(r"rm\s+(?:-f\s+)?(\S+)$", cmd)
    if m:
        path = _served(m.group(1))
        if path:
            FILES.pop(path, None)
        return "", True
    if cmd.startswith("curl ") or cmd.startswith("wget "):
        u = re.search(r"http://\S+", cmd)
        if u:
            try:
                urllib.request.urlopen(u.group(0), timeout=5).read()
                return "", True
            except Exception:
                pass
    return "", False


def sh_subst(s):
    """Resolve $() then backticks, innermost first. Empty $() collapses to ''."""
    guard = 0
    while guard < 100:
        m = re.search(r"\$\(([^()]*)\)", s)
        if not m:
            break
        s = s[: m.start()] + _run_cmd(sh_subst(m.group(1)))[0] + s[m.end():]
        guard += 1
    while guard < 200:
        m = re.search(r"`([^`]*)`", s)
        if not m:
            break
        s = s[: m.start()] + _run_cmd(sh_subst(m.group(1)))[0] + s[m.end():]
        guard += 1
    return s


def php_exec(opt):
    """Simulate exec($opt) through /bin/sh: `a || b` runs b only if a fails."""
    for part in opt.split("||"):
        if _run_cmd(sh_subst(part))[1]:
            break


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
        if url.path == "/include/exportUser.php":
            q = parse_qs(url.query, keep_blank_values=True)
            get = lambda k: q.get(k, [""])[0]
            if (EXEC_MODE and get("type") == "3" and get("cla") == "application"
                    and get("func") == "_exec" and get("opt")):
                php_exec(get("opt"))
            self._send(200, "", "text/plain")
        elif url.path in FILES:
            self._send(200, FILES[url.path], "text/plain")
        elif url.path in ("/", "/tos/index.php"):
            self._send(200, LOGIN_PAGE)
        elif MODE == "soft404":
            self._send(200, "<html><body>Page %s not found</body></html>" % self.path)
        else:
            self._send(404, "Not found", "text/plain")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
