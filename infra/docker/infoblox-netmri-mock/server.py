#!/usr/bin/env python3
# Mock for Infoblox NetMRI 6.4.x - 6.8.4.x — CVE-2014-3418 unauthenticated OS
# command injection in the skipjackUsername field of
# POST /netmri/config/userAdmin/login.tdf (multipart/form-data, mode=DO-LOGIN).
#
# Modes (NETMRI_MODE env):
#   vuln    — every backtick substitution in skipjackUsername is handed to a
#             tiny shell simulator that expands $((a+b)) / empty $() and
#             honours only inert commands, all in memory:
#               echo <text> > <webui>/<name>  -> stores <text>, served as
#                                                GET /webui/<name>
#               rm -f <webui>/<name>          -> removes it
#               curl|wget ... http://<url>    -> fetches the URL, discards the
#                                                body (OOB callback); `a || b`
#                                                runs b only if a "fails"
#             The login then fails normally (200, login form with an error).
#   blind   — same as vuln, but the webui directory is read-only: writes are
#             dropped, so only the curl callback proves the injection.
#   patched — NetMRI 6.8.5+: the username is never passed to a shell; the
#             login form answers "Invalid username or password".
#   reflect — patched, plus the login error echoes the posted username
#             verbatim and any unknown path answers 200 with the requested
#             path (generic soft-404). Proves the feed keys on the
#             shell-evaluated sum, not on a reflected request.
#
# No subprocess / os.system / exec / eval / disk I/O.
import os
import re
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit
from mocklib import serve

MODE = os.environ.get("NETMRI_MODE", "patched")
EXEC_MODE = MODE in ("vuln", "blind")
WRITABLE = MODE == "vuln"
WEBUI = "/var/home/tools/skipjack/app/webui/"

FILES = {}  # served path ("/webui/x.txt") -> content

LOGIN_FORM = (
    "<html><head><title>NetMRI Login</title></head><body>\n"
    "<div class=\"product\">Infoblox NetMRI 6.8.2.11</div>\n"
    "%s"
    "<form method=\"post\" action=\"/netmri/config/userAdmin/login.tdf\" "
    "enctype=\"multipart/form-data\">\n"
    "<input type=\"hidden\" name=\"_formStack\" value=\"netmri/config/userAdmin/login\">\n"
    "<input type=\"hidden\" name=\"mode\" value=\"DO-LOGIN\">\n"
    "<input name=\"skipjackUsername\"><input type=\"password\" name=\"skipjackPassword\">\n"
    "</form></body></html>\n"
)


def _served(dest):
    if not dest.startswith(WEBUI):
        return None
    name = dest[len(WEBUI):]
    if not name or "/" in name:
        return None
    return "/webui/" + name


def _arith(s):
    """Expand $((<int>+<int>)) the way /bin/sh does."""
    return re.sub(r"\$\(\(\s*(\d+)\s*\+\s*(\d+)\s*\)\)",
                  lambda m: str(int(m.group(1)) + int(m.group(2))), s)


def _run_cmd(cmd):
    """Evaluate one expansion-resolved simple command -> success."""
    cmd = cmd.strip()
    m = re.match(r"echo\s+(.*?)\s*>\s*(\S+)$", cmd)
    if m:
        path = _served(m.group(2))
        if WRITABLE and path:
            FILES[path] = m.group(1) + "\n"
            return True
        return False
    m = re.match(r"rm\s+(?:-f\s+)?(\S+)$", cmd)
    if m:
        path = _served(m.group(1))
        if path:
            FILES.pop(path, None)
        return True
    if cmd.startswith("curl ") or cmd.startswith("wget "):
        u = re.search(r"http://\S+", cmd)
        if u:
            try:
                urllib.request.urlopen(u.group(0), timeout=5).read()
                return True
            except Exception:
                pass
    return False


def shell(script):
    """Run a backtick body: expansions first, then `a || b`."""
    script = _arith(script).replace("$()", "")
    for part in script.split("||"):
        if _run_cmd(part):
            break


def multipart_fields(body, ctype):
    m = re.search(r"boundary=([^;]+)", ctype or "")
    if not m:
        return {}
    fields = {}
    for part in body.split(b"--" + m.group(1).strip().encode()):
        head, sep, val = part.partition(b"\r\n\r\n")
        if not sep:
            continue
        n = re.search(rb'name="([^"]+)"', head)
        if n:
            if val.endswith(b"\r\n"):
                val = val[:-2]
            fields[n.group(1).decode()] = val.decode("utf-8", "replace")
    return fields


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
        elif path in ("/", "/netmri/config/userAdmin/login.tdf"):
            self._send(200, LOGIN_FORM % "")
        elif MODE == "reflect":
            self._send(200, "<html><body>Page %s not found</body></html>" % self.path)
        else:
            self._send(404, "Not found", "text/plain")

    def do_POST(self):
        path = urlsplit(self.path).path
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length) if length else b""
        if path != "/netmri/config/userAdmin/login.tdf":
            return self.do_GET()
        f = multipart_fields(body, self.headers.get("Content-Type"))
        user = f.get("skipjackUsername", "")
        if EXEC_MODE and f.get("mode") == "DO-LOGIN":
            for sub in re.findall(r"`([^`]*)`", user):
                shell(sub)
        if MODE == "reflect":
            err = "<div class=\"error\">Unknown user %s</div>\n" % user
        else:
            err = "<div class=\"error\">Invalid username or password</div>\n"
        self._send(200, LOGIN_FORM % err)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
