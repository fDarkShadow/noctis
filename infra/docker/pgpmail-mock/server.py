#!/usr/bin/env python3
"""PGPMail.pl mock — recipient / pgpuserid command injection (CVE-2001-0937).

PGPMail.pl 1.31 is Matt Wright's FormMail 1.5 extended to PGP-encrypt the
submitted form. It parses the query string (GET) or the body (POST) the
FormMail way (split on `&`, `+` -> space, %XX decoded) and then opens two
write pipes through /bin/sh with unfiltered form fields (BugTraq, 2001-11-29):

    open (MAIL, "|$mailprog $CONFIG{'recipient'}")
    open (PGP, "|$pgpprog -fea +VERBOSE=0 \"$CONFIG{'pgpuserid'}\" > $pgptmp")

The shell's stdout is the CGI's stdout, so whatever an injected command prints
goes to the web server *before* the script's own "Content-type" header. Like
Apache, this mock parses the CGI output: a first block that is not a valid
header block gives 500 Internal Server Error (the output is lost), a valid one
is served as the page. sendmail run with no recipient prints "Recipient names
must be specified" on stdout and pgp in filter mode prints the ciphertext on
stdout, so an injection only shows its output when it silences them
(`>/dev/null`) and prints its own header first.

PGPMAIL_MODE
  vuln       both sinks injectable (1.31).
  vuln_pgp   recipient fixed (sendmail -t), pgpuserid still injectable.
  patched    advisory fix: sendmail -t, pgpuserid reduced to its first
             [A-Za-z0-9]+ run. The thank-you page reflects the decoded
             recipient (raw, as FormMail does), so a mere echo of the request
             cannot prove anything.

The shell simulator expands ${IFS}, splits on `;` outside double quotes and
knows: echo (with `expr <a> - <b>` evaluated), sendmail, pgp, and `>` (the
command's stdout is discarded). No subprocess / os.system / eval / file I/O.
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote_plus

from mocklib import serve  # provided by noctis/py-mock-base

MODE = os.environ.get("PGPMAIL_MODE", "patched")
MAIL_VULN = MODE == "vuln"
PGP_VULN = MODE in ("vuln", "vuln_pgp")

SCRIPT = re.compile(r"^/cgi-bin/PGPMail\.pl$")
EXPR = re.compile(r"`expr (\d+) - (\d+)`")
MAILPROG = "/usr/lib/sendmail"
PGPPROG = "/usr/local/bin/pgp"


def split_unquoted(line, sep):
    parts, cur, quoted = [], "", False
    for ch in line:
        if ch == '"':
            quoted = not quoted
        if ch == sep and not quoted:
            parts.append(cur)
            cur = ""
        else:
            cur += ch
    parts.append(cur)
    return parts


def run_one(cmd):
    redirected = ">" in "".join(cmd.split('"')[0::2])  # a `>` outside quotes
    cmd = cmd.split(">")[0] if redirected else cmd
    cmd = EXPR.sub(lambda m: str(int(m.group(1)) - int(m.group(2))), cmd)
    words = cmd.replace('"', "").split()
    out = ""
    if not words:
        out = ""
    elif words[0] == "echo":
        out = " ".join(words[1:]) + "\n"
    elif words[0] == MAILPROG and len(words) == 1:
        out = "Recipient names must be specified\n"
    elif words[0] == PGPPROG:
        out = "-----BEGIN PGP MESSAGE-----\nhQEMA0Lr\n-----END PGP MESSAGE-----\n"
    return "" if redirected else out


def shell(line):
    line = line.replace("${IFS}", " ")
    return "".join(run_one(c) for c in split_unquoted(line, ";"))


def cgi_output(form):
    recipient = form.get("recipient", "")
    if not recipient:
        return ("Content-type: text/html\n\n<html><body><h1>Error: No Recipient</h1>"
                "<p>No recipient was specified in the form.</p></body></html>")
    out = shell("%s %s" % (MAILPROG, recipient) if MAIL_VULN else "%s -t" % MAILPROG)
    userid = form.get("pgpuserid", "")
    if not PGP_VULN:
        m = re.search(r"[A-Za-z0-9]+", userid)
        userid = m.group(0) if m else ""
    out += shell('%s -fea +VERBOSE=0 "%s" > /tmp/pgp4711' % (PGPPROG, userid))
    # The script's own page, written by perl after the pipes (block-buffered STDOUT).
    out += ("Content-type: text/html\n\n<html><head><title>Thank You</title></head><body>"
            "<h1>Thank You For Filling Out This Form</h1>"
            "<p>Below is what you submitted to %s</p><hr></body></html>" % recipient)
    return out


def as_http(out):
    """Apache's CGI header parsing: the first block must be valid headers."""
    head, sep, body = out.partition("\n\n")
    headers = head.split("\n") if sep else []
    if not headers or any(":" not in h for h in headers):
        return 500, "text/html", "<html><body><h1>Internal Server Error</h1></body></html>"
    ctype = "text/html"
    for h in headers:
        k, _, v = h.partition(":")
        if k.strip().lower() == "content-type":
            ctype = v.strip()
    return 200, ctype, body


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode("latin-1", "replace")
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _handle(self, data):
        path = self.path.partition("?")[0]
        if not SCRIPT.match(path):
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")
            return
        form = {}
        for pair in data.split("&"):
            k, _, v = pair.partition("=")
            form[unquote_plus(k, encoding="latin-1")] = unquote_plus(v, encoding="latin-1")
        code, ct, body = as_http(cgi_output(form))
        self._send(code, body, ct)

    def do_GET(self):
        self._handle(self.path.partition("?")[2])

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        self._handle(self.rfile.read(n).decode("latin-1") if n else "")


if __name__ == "__main__":
    serve(Handler, HTTPServer)  # HTTP:80 + HTTPS:443 (cert from the base image)
