#!/usr/bin/env python3
# Mock for TerraMaster TOS < 3.0.34 — CVE-2017-9328, unauthenticated shell
# metacharacter injection in /include/ajax/GetTest.php.
#
# The vulnerable script does (PHP, POST body `dev`, `testtype`):
#     $file = "/mnt/base/." . basename($data['dev']) . "test";
#     if ($data['testtype'] != 'stop') {
#         $line = $data['dev'] . ':' . $data['testtype'] . ":" . time();
#         shell_exec("echo -e \"" . $line . "\" > $file");
#         $return = smartscan($data['dev'], $data['testtype']);   // undefined
# so a `$(...)` inside `testtype` runs as root, with the script directory
# (/include/ajax/ under the web root) as working directory.
#
# Modes (TERRAMASTER_MODE env):
#   vuln    — the `$line` string is run through a tiny shell simulator that
#             resolves $((a+b)) and $() and honours only inert commands, all
#             in memory:
#               echo <text> > <name>   -> stores <text> as /include/ajax/<name>
#               rm -f <name>           -> removes it
#               curl|wget ... http://<url> -> fetches the URL, discards body
#             then answers with the real PHP fatal error (smartscan()).
#   blind   — same as vuln, but files written by the shell are not served
#             (read-only / non-served cwd): only the curl callback proves it.
#   patched — TOS 3.0.34+: testtype is never handed to a shell.
#   soft404 — patched, plus a catch-all 200 page echoing the requested path.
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
AJAX = "/include/ajax/"

FILES = {}  # served path -> content

LOGIN_PAGE = (
    "<html><head><title>TOS</title></head><body>\n"
    "<div id=\"login\">TerraMaster TOS 3.0.30 - Sign in</div>\n</body></html>\n"
)
FATAL = (
    "<br />\n<b>Fatal error</b>:  Call to undefined function smartscan() in "
    "<b>/mnt/base/www/include/ajax/GetTest.php</b> on line <b>12</b><br />\n"
)


def _run_cmd(cmd):
    """Evaluate one substitution-resolved command; returns its stdout."""
    out = []
    for part in re.split(r"\|\||;", cmd):
        part = part.strip()
        m = re.match(r"echo\s+(.*?)\s*>\s*(\S+)$", part)
        if m:
            text, dest = m.group(1), m.group(2)
            if MODE == "vuln" and "/" not in dest:
                FILES[AJAX + dest] = text + "\n"
            continue
        if part.startswith("echo"):
            out.append(part[4:].strip())
            continue
        m = re.match(r"rm\s+(?:-f\s+)?(\S+)$", part)
        if m:
            FILES.pop(AJAX + m.group(1), None)
            continue
        if part.startswith("curl ") or part.startswith("wget "):
            u = re.search(r"http://\S+", part)
            if u:
                try:
                    urllib.request.urlopen(u.group(0), timeout=5).read()
                    break  # `curl ... || wget ...`: wget only if curl failed
                except Exception:
                    pass
    return "\n".join(out)


def sh_subst(s):
    """Resolve $((a+b)), then $() innermost first. Empty $() collapses."""
    s = re.sub(r"\$\(\((\d+)\+(\d+)\)\)", lambda m: str(int(m.group(1)) + int(m.group(2))), s)
    for _ in range(100):
        m = re.search(r"\$\(([^()]*)\)", s)
        if not m:
            break
        s = s[: m.start()] + _run_cmd(sh_subst(m.group(1))) + s[m.end():]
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

    def do_GET(self):
        path = urlsplit(self.path).path
        if path in FILES:
            self._send(200, FILES[path], "text/plain")
        elif path in ("/", "/index.php"):
            self._send(200, LOGIN_PAGE)
        elif path == "/include/ajax/GetTest.php":
            self._send(200, FATAL if EXEC_MODE else "")
        elif MODE == "soft404":
            self._send(200, "<html><body>Page %s not found</body></html>" % path)
        else:
            self._send(404, "Not found", "text/plain")

    def do_POST(self):
        path = urlsplit(self.path).path
        if path != "/include/ajax/GetTest.php":
            return self.do_GET()
        n = int(self.headers.get("Content-Length") or 0)
        data = parse_qs(self.rfile.read(n).decode("latin-1"), keep_blank_values=True)
        dev = data.get("dev", [""])[0]
        testtype = data.get("testtype", [None])[0]
        if testtype is not None and testtype != "stop":
            if EXEC_MODE:
                sh_subst("%s:%s:0" % (dev, testtype))  # echo -e "<line>" > file
                return self._send(200, FATAL)
            return self._send(200, '{"status":"ok"}', "application/json")
        self._send(200, "")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
