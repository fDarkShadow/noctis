#!/usr/bin/env python3
# Mock for Narcissus (Angstrom online image builder) — CVE-2012-10033
# unauthenticated OS command injection through the `release` POST parameter of
# backend.php (action=configure_image).
#
# Env:
#   NARCISSUS_MODE   vuln | patched (default patched)
#   NARCISSUS_DIR    install dir, default "/narcissus-master" ("" = web root)
#   NARCISSUS_INDEX  "1" (default) serves <dir>/index.html with the Narcissus
#                    title; "0" serves no index page, so only backend.php's
#                    "Invalid action" error identifies the install
#
# vuln    — `release` is spliced into a simulated
#           `scripts/configure-image.sh <machine> <name>-image <release> && exit`
#           shell line like passthru() does. A tiny shell simulator resolves
#           `expr a + b` backticks and $((a+b)), splits on `|` / `;` and
#           honours only `echo`.
# patched — `release` is passed as one quoted argument (escapeshellarg): the
#           configure script rejects it and the page echoes the literal value
#           (so the feed must not key on reflection).
#
# No subprocess / os.system / exec / eval / disk I/O.
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

VULN_MODE = os.environ.get("NARCISSUS_MODE", "patched") == "vuln"
BASE = os.environ.get("NARCISSUS_DIR", "/narcissus-master").rstrip("/")
INDEX = os.environ.get("NARCISSUS_INDEX", "1") == "1"

INDEX_HTML = ("<html><head>"
              "<title>Narcissus - Online image builder for the angstrom distribution</title>"
              "</head><body><h1>Narcissus</h1>"
              "<form id=\"machineform\"><select name=\"machine\">"
              "<option>beagleboard</option></select></form></body></html>\n")


def configure(machine, release):
    if release not in ("stable", "unstable", "2010.x", "2011.03"):
        return ["Unknown release %s for %s, aborting" % (release, machine)]
    return ["Configuring %s image for %s" % (release, machine),
            "Generating package lists... done"]


def sim_shell(line, machine):
    """Run a `|`/`;`/`&&`-separated line; only echo and the configure script."""
    line = re.sub(r"`\s*expr\s+(\d+)\s*\+\s*(\d+)\s*`",
                  lambda m: str(int(m.group(1)) + int(m.group(2))), line)
    line = re.sub(r"\$\(\(\s*(\d+)\s*\+\s*(\d+)\s*\)\)",
                  lambda m: str(int(m.group(1)) + int(m.group(2))), line)
    out = []
    for cmd in re.split(r"\|\||&&|[|;]", line):
        cmd = cmd.strip()
        if cmd.startswith("scripts/configure-image.sh"):
            args = cmd.split()
            rel = args[3] if len(args) > 3 else ""
            out = configure(machine, rel)   # a following pipe consumes it
        elif cmd == "echo" or cmd.startswith("echo "):
            out = [cmd[4:].strip()]
    return out


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str): body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _form(self):
        n = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(n).decode("latin-1") if n else ""
        return {k: v[0] for k, v in parse_qs(raw, keep_blank_values=True).items()}

    def do_GET(self, form=None):
        path = urlsplit(self.path).path
        if INDEX and path in (BASE + "/", BASE + "/index.html"):
            self._send(200, INDEX_HTML)
            return
        if path != BASE + "/backend.php":
            self._send(404, "<html><body>Not Found</body></html>\n")
            return
        form = form or {}
        action = form.get("action", "")
        if not action:
            self._send(200, "Invalid action: ")
            return
        if "machine" not in form:
            self._send(200, "Invalid machine")
            return
        machine = re.sub(r"[^A-Za-z0-9_.-]", "", form["machine"].split("/")[-1])
        name = re.sub(r"[^A-Za-z0-9_.-]", "", form.get("name", "")) or "unnamed"
        release = form.get("release", "") or "stable"
        if action != "configure_image":
            self._send(200, "Machine: %s, name: %s\n" % (machine, name))
            return
        body = "Machine: %s, name: %s\n" % (machine, name)
        if VULN_MODE:
            lines = sim_shell("scripts/configure-image.sh %s %s-image %s && exit"
                              % (machine, name, release), machine)
        else:
            lines = configure(machine, "'" + release.replace("'", "'\\''") + "'")
        body += "".join(l + "\n" for l in lines)
        self._send(200, body)

    def do_POST(self):
        self.do_GET(self._form())


if __name__ == "__main__":
    serve(Handler, HTTPServer)
