#!/usr/bin/env python3
"""Seagull PHP Framework 0.6.7 mock — CVE-2010-3212.

Serves, under /, /seagull/www and /Seagull:
  index.php                    home page ("Seagull Framework :: Home" title)
  index.php/user/password/     PasswordMgr "Retrieve password" form; with
                               ?action=retrieve&submitted=… it runs
      SELECT * FROM usr WHERE email = '<frmEmail>'
        AND security_question = <frmQuestion>        (unquoted, unescaped)
        AND security_answer = '<frmAnswer>'
    then redirects (302) to the default page when no account matched.

Database behaviour (checked against MariaDB 10.11 with the real query shape):
  * a MySQL versioned comment /*!50012 … */ is executed (server >= 5.0.12);
  * "1 AND (SELECT 1 FROM (SELECT SLEEP(n))alias)" sleeps n seconds once,
    raises no error and matches no row (the e-mail is random);
  * any other non-numeric text is an SQL error. In Seagull 0.6.7 the DB_Error
    object returned by getOne() is then used as a user id: intval() turns it into
    1 and the administrator's password is reset and mailed — the mock answers
    with the debug notice a development-mode install prints
    ("Object of class DB_Error could not be converted to int", source context
    showing $this->whereAdd) and counts the reset in /noctis-resets.

SEAGULL_MODE:
  vuln     the injection above.
  pgsql    vulnerable code on PostgreSQL: /*! … */ is a plain comment there,
           so the timed payload sleeps nowhere — must stay clean.
  tarpit   not vulnerable: a WAF delaying every request carrying a non-zero
           SLEEP by the same 8 s (SLEEP(0) answers at once) — must stay clean.
  patched  frmQuestion cast to an integer before the query.
"""
import os
import re
import time
from html import escape
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit, parse_qs

from mocklib import serve

MODE = os.environ.get("SEAGULL_MODE", "patched")
DIRS = ("", "/seagull/www", "/Seagull", "/seagull")
RESETS = 0

EMAIL_RE = re.compile(r"^[-\w.+]+@(?:[a-z0-9](?:[-a-z0-9]*[a-z0-9])?\.)+[a-z]{2,}$", re.I)
VERSIONED = re.compile(r"/\*!(\d{5})?(.*?)\*/", re.S)
SLEEP_RE = re.compile(
    r"^\s*1\s+AND\s+\(\s*SELECT\s+1\s+FROM\s+\(\s*SELECT\s+SLEEP\s*\(\s*(\d+)\s*\)\s*\)\s*\w+\s*\)\s*$", re.I)

HEAD = ('<!DOCTYPE html PUBLIC "-//W3C//DTD XHTML 1.0 Transitional//EN">\n<html><head>'
        '<title>Seagull Framework :: {}</title></head><body><div id="header">'
        '<h1>Seagull Framework</h1></div>\n')
FOOT = '\n<div id="footer">Powered by <a href="http://seagullproject.org">Seagull PHP Framework</a></div></body></html>'

FORM = """<h1>Retrieve password</h1>
<div class="message">{msg}</div>
<form id="forgotPasswd" method="post" action="">
    <p>Enter the email address you registered with.</p>
    <fieldset class="hide"><input type="hidden" name="action" value="retrieve" /></fieldset>
    <fieldset class="lastChild"><legend>Retrieve password</legend><ol class="clearfix">
        <li><label for="frmEmail"><em>*</em> Email</label><div>
            <input id="frmEmail" class="text" type="text" name="frmEmail" value="" /></div></li>
        <li><label for="frmQuestion"><em>*</em> Security question</label><div>
            <select id="frmQuestion" name="frmQuestion">
<option value="0">Your mother's maiden name</option>
<option value="1">Your first pet's name</option>
</select></div></li>
        <li><label for="frmAnswer"><em>*</em> Answer</label><div>
            <input id="frmAnswer" class="text" type="password" name="frmAnswer" value="" /></div></li>
    </ol></fieldset>
    <p class="fieldIndent"><input class="button" type="submit" name="submitted" value="retrieve" /></p>
</form>"""

NOTICE = """<hr />
<div id="errorWrapper" class="errorContent">
        <strong>MESSAGE</strong>: Object of class DB_Error could not be converted to int<br />
        <strong>TYPE:</strong> NOTICE<br />
        <strong>FILE:</strong> /var/www/seagull/lib/pear/DB/DataObject.php<br />
        <strong>LINE:</strong> 2488<br />
        <strong>DEBUG INFO:</strong>
        <p>2487: /* this is probably an error condition! */<br />
<span style="color:red">2488:             $this-&gt;whereAdd(" $kSql = ".intval($this-&gt;$k));</span></p>
</div>
<hr />"""


def run_query(question):
    """Returns 'error' or 'none' (no row) for the security_question expression."""
    if MODE == "patched":
        m = re.match(r"\s*(\d+)", question)  # (int) cast
        question = m.group(1) if m else "0"
    if MODE == "pgsql":
        expr = VERSIONED.sub(" ", question)        # plain comment on PostgreSQL
    else:
        expr = VERSIONED.sub(lambda m: " " + m.group(2) + " ", question)
    if re.fullmatch(r"\s*\d+\s*", expr):
        return "none"
    s = SLEEP_RE.match(expr)
    if s:
        time.sleep(min(int(s.group(1)), 20))
        return "none"
    return "error"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8", headers=()):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        global RESETS
        url = urlsplit(self.path)
        qs = {k: v[0].strip() for k, v in parse_qs(url.query, keep_blank_values=True).items()}
        path = url.path
        if path == "/noctis-resets":
            self._send(200, str(RESETS), "text/plain")
            return
        base = None
        for d in DIRS:
            if path.startswith(d + "/index.php"):
                base, rest = d, path[len(d) + len("/index.php"):]
                break
        if base is None:
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")
            return
        if rest in ("", "/"):
            self._send(200, HEAD.format("Home") + "<p>Welcome to Seagull</p>" + FOOT)
            return
        if rest.rstrip("/") != "/user/password":
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")
            return
        if MODE == "tarpit" and re.search(r"SLEEP\(\s*[1-9]", qs.get("frmQuestion", ""), re.I):
            time.sleep(8)
        if qs.get("action") == "retrieve" and qs.get("submitted"):
            email, question, answer = qs.get("frmEmail", ""), qs.get("frmQuestion", ""), qs.get("frmAnswer", "")
            if not (EMAIL_RE.match(email) and question and answer):
                self._send(200, HEAD.format("Retrieve password")
                           + FORM.format(msg="Please fill in the indicated fields") + FOOT)
                return
            if run_query(question) == "error":
                # DB_Error used as a user id: intval() → 1, admin password reset.
                RESETS += 1
                self._send(200, NOTICE + HEAD.format("Retrieve password")
                           + FORM.format(msg="password emailed out") + FOOT)
                return
            self._send(302, "", headers=(("Location", f"http://{escape(self.headers.get('Host', 'localhost'))}{base}/index.php/default/"),))
            return
        self._send(200, HEAD.format("Retrieve password") + FORM.format(msg="") + FOOT)

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
