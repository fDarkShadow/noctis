#!/usr/bin/env python3
"""Fonality trixbox mock — user-mode help page (id_nodo XSS, CVE-2014-5110) and the
maintenance panel home module (lang command injection, CVE-2014-5112).

TRIXBOX_MODE:
  vuln            id_nodo reflected raw in an attribute; /maint/ behind Basic auth,
                  lang reaches a (simulated) shell whose output is printed
  vuln_open       as vuln, but /maint/ needs no login
  vuln_blind      as vuln, but the command output is not printed (only the OOB
                  callback proves the injection)
  vuln_mq         as vuln, PHP magic_quotes_gpc: quotes reach the page as \\"
  vuln_dquote     as vuln, but lang sits inside a double-quoted shell argument:
                  only command substitutions run, and their output is not shown
                  (only the OOB callback proves the injection)
  squote          trixbox pages, id_nodo reflected raw in a single-quoted
                  attribute (a double quote cannot break out) — must stay clean
  patched         id_nodo HTML-escaped; lang must be a plain language name
  static          patched behaviour, plus pages that always carry the well-known
                  onmouseover=alert(document.cookie) text and an echo of lang
  other           a non-trixbox site answering every path (no title, reflects
                  id_nodo raw inside a tag) — the product gate must stop it
TRIXBOX_CREDS     maintenance account user:password (default maint:password)
"""
import base64
import html
import os
import re
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer
from socketserver import ThreadingMixIn
from urllib.parse import urlsplit, parse_qs

from mocklib import serve

MODE = os.environ.get("TRIXBOX_MODE", "patched")
VULN = MODE.startswith("vuln")
CREDS = os.environ.get("TRIXBOX_CREDS", "maint:password")

USER_HOME = (
    "<html><head><title>trixbox - User Mode</title></head><body>"
    "<h1>trixbox - User Mode</h1><a href=\"/maint/\">switch</a></body></html>"
)


def fake_shell(cmdline):
    """Simulate /bin/sh for the two benign probes the feed sends."""
    out = ""
    # Split on ; and drop a trailing # comment, like the shell would.
    for part in cmdline.split(";"):
        part = part.split(" #")[0].strip()
        m = re.fullmatch(r"echo NOCTIS`expr (\d+) \+ (\d+)`", part)
        if m:
            out += "NOCTIS%d\n" % (int(m.group(1)) + int(m.group(2)))
            continue
        m = re.search(r"curl -s -m 5 (http://[^ |)]+)", part)
        if m:
            url = m.group(1).replace("''", "")  # shell quote removal
            try:
                urllib.request.urlopen(url, timeout=5).read()
            except Exception:
                pass
    return out


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", extra=None):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _authed(self):
        if MODE == "vuln_open":
            return True
        h = self.headers.get("Authorization", "")
        want = "Basic " + base64.b64encode(CREDS.encode()).decode()
        return h == want

    def do_GET(self):
        u = urlsplit(self.path)
        path = u.path
        qs = parse_qs(u.query, keep_blank_values=True)

        if MODE == "other":
            val = qs.get("id_nodo", [""])[0]
            return self._send(200, "<html><body><a href=\"x?id_nodo=%s\">x</a></body></html>" % val)

        for prefix in ("", "/trixbox"):
            if path == prefix + "/user/index.php":
                return self._send(200, USER_HOME)
            if path == prefix + "/user/help/html/index.php":
                val = qs.get("id_nodo", ["1"])[0]
                q = "'" if MODE == "squote" else '"'
                if MODE == "vuln_mq":
                    val = val.replace("\\", "\\\\").replace("\"", "\\\"").replace("'", "\\'")
                elif not VULN and MODE != "squote":
                    val = html.escape(val, quote=True)
                body = (
                    "<html><head><title>trixbox help</title></head><body>"
                    "<frameset><frame src=%scontent.php?id_nodo=%s%s></frameset>" % (q, val, q)
                )
                if MODE == "static":
                    body += "<!-- onmouseover=alert(document.cookie) -->"
                return self._send(200, body + "</body></html>")

        if path.startswith("/maint/"):
            if not self._authed():
                return self._send(401, "<h1>401 Authorization Required</h1>",
                                  extra={"WWW-Authenticate": 'Basic realm="trixbox Administrator"'})
            if path == "/maint/modules/home/index.php":
                lang = qs.get("lang", ["english"])[0]
                out = ""
                if VULN:
                    # Real module: shell command built with the raw lang value.
                    if MODE == "vuln_dquote":
                        # cat "<dir>/<lang>.txt": only `...` substitutions run.
                        for sub in re.findall(r"`([^`]*)`", lang):
                            fake_shell(sub)
                    else:
                        out = fake_shell("cat /var/www/html/maint/modules/home/lang/" + lang + ".txt")
                    if MODE in ("vuln_blind", "vuln_dquote"):
                        out = ""
                elif not re.fullmatch(r"[a-z]+", lang):
                    lang = "english"
                body = "<html><head><title>trixbox - Admin Mode</title></head><body><pre>%s</pre>" % out
                if MODE == "static":
                    body += "<p>lang=%s NOCTIS1234567</p>" % html.escape(lang)
                return self._send(200, body + "</body></html>")
            return self._send(200, "<html><body>trixbox maint</body></html>")

        return self._send(404, "Not found")

    def do_POST(self):
        self.do_GET()


class ThreadingHTTPServer(ThreadingMixIn, HTTPServer):
    daemon_threads = True


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
