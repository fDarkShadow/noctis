#!/usr/bin/env python3
"""Symantec Web Gateway 5.0.x mock — /spywall/pbcontrol.php command injection (CVE-2012-2953).

The real Spywall API's proxy_file() pastes the `filename` parameter inside
double quotes into an exec() call without filtering, so `x";<cmd>;"` closes the
quoted argument and runs <cmd> as the web server user. Unparameterised, the
endpoint answers the body "0". Fixed in 5.0.3.18.

Modes (SWG_MODE):
  vuln     emulates the injected command and appends its output to the reply.
  blind    emulates the command (sleep, wget/curl callback) but prints nothing.
  reflect  echoes the raw filename back in an error, never executes it (FP trap).
  tarpit   never executes; delays every request whose filename holds `;` by the
           same ~8 s, like a WAF/IPS tarpit (timing FP trap).
  patched  filename that is not [A-Za-z0-9._-] is rejected, nothing runs.

CVE-2012-2957 (/spywall/languageTest.php, `language` include path):
  vuln          serves a canned /etc/passwd when the traversal resolves to it
                (the trailing NUL cuts the script's suffix); any other file gives
                the PHP include warning.
  lfi_honeypot  serves the passwd content whatever `language` holds (FP trap).
  other modes   the script answers 200 without including anything.

CVE-2012-0297 / CVE-2012-0299 (access-log poisoning via /spywall/releasenotes.php,
`relfile` include path):
  vuln     any request that doesn't match a known script is recorded verbatim
           (self.path, undecoded) into an in-memory ACCESS_LOG; a releasenotes.php
           relfile traversal ending in access_log scans ACCESS_LOG for the one PHP
           statement the noctis feed can send (`<?="X".(A+B);?>`, the short echo
           tag, which — unlike `<?php echo` — needs no whitespace, so the whole
           statement is one HTTP request-line token) and prints its computed
           output, i.e. runs the poisoned log as PHP.
  patched  relfile holding ".." is rejected (403); nothing is logged or included.

CVE-2012-0298 (releasenotes.php `relfile` traversal to /etc/passwd):
  vuln          serves the canned passwd when the traversal resolves to it.
  lfi_honeypot  serves the passwd content whatever `relfile` holds (FP trap).
  patched       relfile holding ".." is rejected (403).

CVE-2012-2977 (POST /spywall/temppassword.php, unauthenticated password-change flow):
  vuln          answers a USERNAME + mismatched password pair with the temporary-password
                page text; nothing is stored.
  lfi_honeypot  answers every POST under /spywall/ with that text (FP trap).
  other modes   302 to the login page.

CVE-2013-5013 (/spywall/blacklist.php, reflected XSS in operand[]):
  vuln     prints the operand[] value verbatim inside a single-quoted attribute,
           so a `'><script>..</script>` payload breaks out unencoded.
  other    every other mode HTML-encodes the value (fixed 5.2 behaviour).

Only the commands/statements the noctis feeds send are emulated (echo with
$((a+b)) or "X".(A+B), sleep N, wget/curl to the OOB URL); nothing is passed to
a real shell or interpreter.
"""
import html
import os
import re
import time
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import unquote, urlsplit

from mocklib import serve  # provided by noctis/py-mock-base

MODE = os.environ.get("SWG_MODE", "patched")
PATH = "/spywall/pbcontrol.php"
LANG_PATH = "/spywall/languageTest.php"
RELNOTES_PATH = "/spywall/releasenotes.php"
BLACKLIST_PATH = "/spywall/blacklist.php"
TEMPPW_PATH = "/spywall/temppassword.php"

# In-memory stand-in for the server's access log: every request that falls
# through to the final 404 branch is appended here, undecoded, exactly as a
# real access log would record the raw request line.
ACCESS_LOG = []
POISON_RE = re.compile(r'<\?=\s*"([^"]*)"\.\((\d+)\+(\d+)\);\s*\?>')

PASSWD = ("root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
          "www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\n")

LOGIN = """<html><head><title>Symantec Web Gateway</title></head><body>
<form method="post" action="/spywall/login.php">
Username <input name="USERNAME"> Password <input type="password" name="PASSWORD">
<input type="submit" value="Log In"></form></body></html>
"""


def run_segment(seg, out):
    seg = seg.strip()
    m = re.fullmatch(r"echo\s+(\S*?)\$\(\((\d+)\+(\d+)\)\)(\S*)", seg)
    if m:
        out.append(m.group(1) + str(int(m.group(2)) + int(m.group(3))) + m.group(4))
        return
    m = re.fullmatch(r"echo\s+(.*)", seg)
    if m:
        out.append(m.group(1))
        return
    m = re.fullmatch(r"sleep\s+(\d+)", seg)
    if m:
        time.sleep(min(int(m.group(1)), 15))
        return
    m = re.search(r"\b(?:wget|curl)\b.*?(https?://\S+)", seg)
    if m:
        url = m.group(1).replace("$()", "")
        try:
            urllib.request.urlopen(url, timeout=5).read()
        except Exception:
            pass


def emulate(filename):
    """Mimic exec("/usr/local/bin/proxyfetch \\"$filename\\"").

    Split the command line on `;` outside double quotes; the first segment is
    the vendor's own command, every other one is attacker-controlled.
    """
    line = '/usr/local/bin/proxyfetch "%s"' % filename
    segs = re.findall(r'(?:"[^"]*"|[^;"])+', line)
    out = []
    for seg in segs[1:]:
        # `||` runs the right side only when the left failed: the emulated
        # wget always "succeeds", so keep the first alternative.
        run_segment(seg.split("||")[0], out)
    return out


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
        parts = urlsplit(self.path)
        if parts.path in ("/spywall/login.php", "/"):
            self._send(200, LOGIN)
            return
        if parts.path == LANG_PATH:
            self._language_test(parts)
            return
        if parts.path == RELNOTES_PATH:
            self._release_notes(parts)
            return
        if parts.path == BLACKLIST_PATH:
            self._blacklist(parts)
            return
        if parts.path != PATH:
            # Unmatched request: record it into the access log, exactly like a
            # real server logs every request whatever its outcome, then reply
            # as before.
            if MODE in ("vuln", "blind"):
                ACCESS_LOG.append(self.path)
                if len(ACCESS_LOG) > 200:
                    del ACCESS_LOG[: len(ACCESS_LOG) - 200]
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")
            return
        params = {}
        for kv in parts.query.split("&"):
            k, _, v = kv.partition("=")
            params[unquote(k)] = unquote(v)
        filename = params.get("filename", "")
        if not filename:
            self._send(200, "0", "text/plain")
            return
        if MODE == "patched":
            if not re.fullmatch(r"[A-Za-z0-9._-]+", filename):
                self._send(200, "0", "text/plain")
                return
            self._send(200, "1", "text/plain")
            return
        if MODE == "tarpit":
            if ";" in filename:
                time.sleep(8)
            self._send(200, "1", "text/plain")
            return
        if MODE == "reflect":
            self._send(200, "Error: cannot proxy file %s" % filename, "text/plain")
            return
        out = emulate(filename)
        if MODE == "blind" or not out:
            self._send(200, "1", "text/plain")
            return
        self._send(200, "1\n" + "\n".join(out) + "\n", "text/plain")

    def _language_test(self, parts):
        params = {}
        for kv in parts.query.split("&"):
            k, _, v = kv.partition("=")
            params[unquote(k)] = unquote(v)
        lang = params.get("language", "")
        if MODE == "lfi_honeypot":
            self._send(200, PASSWD, "text/plain")
            return
        if MODE != "vuln":
            self._send(200, "<html><body>Language test</body></html>")
            return
        # A NUL byte truncates the path (the script appends ".php" otherwise).
        target = lang.split("\x00", 1)[0]
        if "\x00" in lang and os.path.normpath("/spywall/lang/" + target) == "/etc/passwd":
            self._send(200, PASSWD, "text/plain")
            return
        self._send(200, "<br />\n<b>Warning</b>: include(%s.php): failed to open stream: "
                   "No such file or directory in <b>/var/www/html/spywall/languageTest.php</b> "
                   "on line <b>12</b><br />\n" % target.replace("<", ""))

    def _blacklist(self, parts):
        operand = ""
        for kv in parts.query.split("&"):
            k, _, v = kv.partition("=")
            if unquote(k) == "operand[]":
                operand = unquote(v)
        shown = operand if MODE == "vuln" else html.escape(operand, quote=True)
        self._send(200, "<html><head><title>Symantec Web Gateway - Blacklist</title></head><body>"
                   "<form method='get' action='/spywall/blacklist.php'>"
                   "<input type='hidden' name='variable[]' value=''>"
                   "<input type='hidden' name='operator[]' value=''>"
                   "<input type='text' name='operand[]' value='%s'>"
                   "</form></body></html>" % shown)

    def _release_notes(self, parts):
        params = {}
        for kv in parts.query.split("&"):
            k, _, v = kv.partition("=")
            params[unquote(k)] = unquote(v)
        relfile = params.get("relfile", "")
        if MODE == "lfi_honeypot":
            # FP trap for CVE-2012-0298: passwd content whatever relfile holds.
            self._send(200, PASSWD, "text/plain")
            return
        if MODE == "patched":
            if ".." in relfile:
                self._send(403, "Access denied.", "text/plain")
                return
            self._send(200, "<html><body><h1>Release Notes</h1></body></html>")
            return
        # CVE-2012-0298: an unfiltered traversal to /etc/passwd is read as-is.
        if MODE == "vuln" and ".." in relfile and os.path.normpath("/var/www/html/spywall/" + relfile) == "/etc/passwd":
            self._send(200, PASSWD, "text/plain")
            return
        if ".." not in relfile or not relfile.rstrip("/").endswith("access_log"):
            self._send(200, "<br />\n<b>Warning</b>: include(%s): failed to open stream: "
                       "No such file or directory in <b>/var/www/html/spywall/releasenotes.php</b> "
                       "on line <b>9</b><br />\n" % relfile.replace("<", ""))
            return
        if MODE != "vuln":
            # "blind" and any other non-"vuln" value: the log is included but
            # holds nothing this mock treats as PHP — fail closed rather than
            # guess at output. No noctis feed targets this branch.
            self._send(200, "")
            return
        out = []
        for raw in ACCESS_LOG:
            m = POISON_RE.search(raw)
            if m:
                out.append(m.group(1) + str(int(m.group(2)) + int(m.group(3))))
        self._send(200, "<html><body>" + "\n".join(out) + "</body></html>")

    def do_POST(self):
        parts = urlsplit(self.path)
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length).decode("latin-1") if length else ""
        if parts.path == TEMPPW_PATH or (MODE == "lfi_honeypot" and parts.path.startswith("/spywall/")):
            self._temp_password(parts, body)
            return
        self.do_GET()

    def _temp_password(self, parts, body):
        """CVE-2012-2977: unauthenticated temporary-password flow."""
        from urllib.parse import parse_qs
        q = {k: v[0] for k, v in parse_qs(body).items()}
        page = ("<html><body>You have logged in using a temporary password. "
                "Please select a new one.<br>Password doesn't match the retyped password"
                "</body></html>")
        if MODE == "lfi_honeypot":  # FP trap: every POST under /spywall/ gets the text
            self._send(200, page)
            return
        if MODE == "vuln" and q.get("USERNAME") and q.get("password") != q.get("password2"):
            self._send(200, page)
            return
        self.send_response(302)
        self.send_header("Location", "/spywall/login.php")
        self.send_header("Content-Length", "0")
        self.end_headers()


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)  # HTTP:80 + HTTPS:443 (cert from the base image)
