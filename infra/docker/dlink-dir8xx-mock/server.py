#!/usr/bin/env python3
"""Mock for CVE-2018-6530 — D-Link DIR-8xx unauthenticated soap.cgi command injection.

The real sink (soapcgi_main in /htdocs/cgibin, per the researcher's write-up):

    controlType = REQUEST_URI after "?service="            (raw, NOT url-decoded)
    sprintf(filename, "%s/%s_%d.sh", "/var/run", controlType, getpid());
    fn = fopen(filename, "a+");                            (fails if controlType has '/')
    if (fn) { fprintf(fn, "rm -f ..."); fclose(fn); system(filename); }

so `service=x;cmd1;cmd2;y` runs `sh -c "/var/run/x;cmd1;cmd2;y_<pid>.sh"`, and the
commands' stdout goes to the CGI's stdout, i.e. into the HTTP reply.

Modes (DLINK_DIR8XX_MODE):
  vuln     — the sink above; the emulated shell output is written ahead of the SOAP
             fault the CGI returns.
  blind    — same sink, but the output is discarded (only side effects such as a
             wget/curl callback happen): TP only through the OOB branch.
  reflect  — the old mock: pre-auth SOAP fault that quotes the service value, no
             command execution (a non-vulnerable handler echoing input) — TN.
  echo     — generic echo/debug server: every request answered 200 with the raw
             request in the body — TN (honeypot false-positive guard, #2363).
  patched  — unauthenticated SOAP calls rejected with 403 — TN.

The shell is emulated (no subprocess): `;`-separated commands, `V=$(printf '\\57')`
style assignments, `${IFS}` / `${V}` / `$V` expansion, `$((a*b))` arithmetic, `echo`,
`rm -f <glob>` (applied to the real /var/run file the CGI created), and `wget` /
`curl` (URL fetched, body discarded). A command containing `(`...`)` groups with
`||` runs its first alternative.
"""
import fnmatch
import glob
import os
import re
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("DLINK_DIR8XX_MODE", "patched")
RUN_DIR = "/var/run"

FAULT = (
    '<?xml version="1.0" encoding="utf-8"?>\n'
    '<SOAP-ENV:Envelope xmlns:SOAP-ENV="http://schemas.xmlsoap.org/soap/envelope/">\n'
    "  <SOAP-ENV:Body>\n"
    "    <SOAP-ENV:Fault>\n"
    "      <faultcode>SOAP-ENV:Client</faultcode>\n"
    "      <faultstring>{msg}</faultstring>\n"
    "    </SOAP-ENV:Fault>\n"
    "  </SOAP-ENV:Body>\n"
    "</SOAP-ENV:Envelope>\n"
)

ARITH = re.compile(r"\$\(\((\d+)\s*\*\s*(\d+)\)\)")
PRINTF_SLASH = re.compile(r"^([A-Za-z_]\w*)=\$\(printf (?:'\\0?57'|\"\\0?57\")\)$")
ASSIGN = re.compile(r"^([A-Za-z_]\w*)=(\S*)$")
URL = re.compile(r"https?://[^\s|)>]+")


def _fetch(url):
    try:
        urllib.request.urlopen(url, timeout=5).read()
    except Exception:
        pass


def _expand(word, env):
    word = word.replace("${IFS}", " ")
    word = re.sub(r"\$\{([A-Za-z_]\w*)\}", lambda m: env.get(m.group(1), ""), word)
    word = re.sub(r"\$([A-Za-z_]\w*)", lambda m: env.get(m.group(1), ""), word)
    return ARITH.sub(lambda m: str(int(m.group(1)) * int(m.group(2))), word)


def _shell(line):
    """Run `line` the way `sh -c` would for the emulated subset; return stdout."""
    env, out = {}, []
    for raw in line.split(";"):
        m = PRINTF_SLASH.match(raw.replace("${IFS}", " "))
        if m:
            env[m.group(1)] = "/"
            continue
        m = ASSIGN.match(raw)
        if m:
            env[m.group(1)] = _expand(m.group(2), env)
            continue
        cmd = _expand(raw, env).strip()
        if cmd.startswith("("):  # (a||b)>/dev/null — run the first alternative
            cmd = cmd[1:].split("||")[0].split(")")[0].strip()
        argv = cmd.split()
        if not argv:
            continue
        if argv[0] == "echo":
            out.append(" ".join(argv[1:]) + "\n")
        elif argv[0] == "rm":
            for pat in [a for a in argv[1:] if not a.startswith("-")]:
                for path in glob.glob(glob.escape(os.path.dirname(pat)) + "/*"):
                    if fnmatch.fnmatchcase(path, pat):
                        os.unlink(path)
        elif argv[0] in ("wget", "curl"):
            u = URL.search(cmd)
            if u:
                _fetch(u.group(0))
        # anything else: "sh: <cmd>: not found" on stderr, nothing on stdout
    return "".join(out)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, code, body, ct="text/xml"):
        if isinstance(body, str):
            body = body.encode("latin-1", "replace")
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _handle(self):
        n = int(self.headers.get("Content-Length", 0) or 0)
        body = self.rfile.read(n) if n else b""

        if MODE == "echo":
            raw = self.requestline + "\r\n" + str(self.headers) + "\r\n"
            self._send(200, "<html><body><pre>" + raw + body.decode("latin-1") + "</pre></body></html>",
                       ct="text/html")
            return

        path, _, query = self.path.partition("?")
        if path != "/soap.cgi":
            self._send(404, "Not found", ct="text/plain")
            return
        if MODE not in ("vuln", "blind", "reflect"):
            self._send(403, "Forbidden", ct="text/plain")
            return
        if not query.startswith("service="):
            self._send(500, FAULT.format(msg="missing service"))
            return
        control_type = query[len("service="):]  # raw REQUEST_URI bytes, as the CGI sees them

        if MODE == "reflect":
            self._send(200, FAULT.format(msg="no handler registered for service: " + control_type))
            return

        output = ""
        filename = "%s/%s_%d.sh" % (RUN_DIR, control_type, os.getpid())
        try:
            with open(filename, "a+") as fn:  # fopen fails on '/' or a too-long name
                fn.write("rm -f %s" % filename)
        except OSError:
            filename = None
        if filename:
            output = _shell(filename)
        if MODE == "blind":
            output = ""
        self._send(200, output + FAULT.format(msg="Invalid SOAPAction"))

    def do_GET(self):
        self._handle()

    def do_POST(self):
        self._handle()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
