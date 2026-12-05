#!/usr/bin/env python3
"""openSIS 4.5 / 5.x login mock for CVE-2014-8366 (index.php USERNAME SQL injection).

OPENSIS_MODE:
  vuln        openSIS 4.5 behaviour: the user name goes into
              UPPER(USERNAME)=UPPER('<user name>') unescaped and db_show_error()
              prints the SQL and the MySQL error ("DB Execute Failed.").
  vuln_noerr  openSIS 5.x flow: the login queries escape the user name, but the
              failed-login path pastes the raw value into
              SELECT MAX(SYEAR) AS SYEAR FROM staff ... UPPER('<user name>'); its error
              page shows "<li>Database SQL error</li>" and the SQL only in an HTML
              comment, no MySQL error text (EXTRACTVALUE proof impossible).
  patched     user name escaped in every query: never a SQL error.
OPENSIS_DIR: install directory ("" = web root, e.g. "/openSIS").
"""
import hashlib
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs

from mocklib import serve

MODE = os.environ.get("OPENSIS_MODE", "patched")
BASE = os.environ.get("OPENSIS_DIR", "")

LOGIN_PAGE = """<html><head><title>openSIS Student Information System</title>
<link rel="shortcut icon" href="favicon.ico"></head>
<BODY onLoad='document.loginform.USERNAME.focus();'>
<table><tr><td class='header_txt'>Student Information System</td></tr></table>
{msg}
<form name=loginform method='post' action='index.php'>
<table>
<tr><td width='40%' align='right'>User Name :</td><td><input type=text name=USERNAME size=25></td></tr>
<tr><td align='right'>Password :</td><td><input type=password name=PASSWORD size=25></td></tr>
</table><input type=submit value='Login'></form></BODY></html>"""

XPATH_RE = re.compile(r"extractvalue\(1,concat\(0x7e,\(SELECT (\d+)\+(\d+)\)\)\)", re.I)


def sql_error(sql):
    """Very small MySQL emulation: unterminated string literal → syntax error;
    a constant EXTRACTVALUE('~…') outside literals → XPATH error. Else None."""
    code, i, in_str = [], 0, False
    while i < len(sql):
        c = sql[i]
        if in_str:
            if c == "'" and sql[i + 1:i + 2] == "'":
                i += 2
                continue
            if c == "'":
                in_str = False
        elif c == "'":
            in_str = True
            code.append(" ")
        else:
            code.append(c)
        i += 1
    if in_str:
        start = sql.rfind("'", 0, len(sql))
        return ("You have an error in your SQL syntax; check the manual that corresponds "
                "to your MySQL server version for the right syntax to use near '%s' at line 1"
                % sql[max(0, start - 20):][:80])
    m = XPATH_RE.search("".join(code))
    if m:
        return "XPATH syntax error: '~%d'" % (int(m.group(1)) + int(m.group(2)))
    return None


def error_page_45(sql, err):
    return ("<html><body><TABLE CELLSPACING=10 BORDER=0>"
            "<TD align=right><b>Date:</TD><TD><pre>12/05/2026 03:00:00</pre></TD>"
            "</TR><TR><TD align=right><b>Failure Notice:</b></TD><TD><pre> DB Execute Failed. </pre></TD>"
            "</TR><TR><TD align=right><b>SQL:</b></TD><TD>%s</TD>"
            "</TR></TR><TR><TD align=right><b>Traceback:</b></TD><TD>/var/www/opensis/index.php at 53</TD>"
            "</TR></TR><TR><TD align=right><b>Additional Information:</b></TD><TD>%s</TD>"
            "</TR></TABLE><!-- SQL STATEMENT: \n\n %s \n\n --></body></html>" % (sql, err, sql))


def error_page_5x(sql):
    return ("<html><body><TABLE CELLSPACING=10 BORDER=0>"
            "<TR><TD align=right><b>Date:</TD><TD><pre>12/05/2026 03:00:00</pre></TD>"
            "</TR><TR><TD align=right></TD><TD>openSIS has encountered an error that could have "
            "resulted from any of the following:<br/><ul><li>Invalid data input</li>"
            "<li>Database SQL error</li><li>Program error</li></ul>"
            "Please take this screen shot and send it to your openSIS representative for "
            "debugging and resolution.</TD></TR></TABLE>"
            "<!-- SQL STATEMENT: \n\n %s \n\n --></body></html>" % sql)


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

    def _route(self):
        return self.path.split("?", 1)[0] in (BASE + "/index.php", BASE + "/")

    def do_GET(self):
        if self._route():
            self._send(200, LOGIN_PAGE.format(msg=""))
        else:
            self._send(404, "<html><body>Not Found</body></html>")

    def do_POST(self):
        if not self._route():
            self._send(404, "<html><body>Not Found</body></html>")
            return
        n = int(self.headers.get("Content-Length") or 0)
        form = parse_qs(self.rfile.read(n).decode("latin-1"), keep_blank_values=True)
        user = form.get("USERNAME", [""])[0]
        pw = form.get("PASSWORD", [""])[0]
        if not (user and pw):
            self._send(200, LOGIN_PAGE.format(msg=""))
            return
        md5 = hashlib.md5(pw.encode()).hexdigest()
        if MODE == "vuln":
            # openSIS 4.5: str_replace("\\","",USERNAME) then the STAFF login query.
            sql = ("SELECT USERNAME,PROFILE,STAFF_ID,LAST_LOGIN,FAILED_LOGIN FROM STAFF WHERE "
                   "SYEAR='2013' AND UPPER(USERNAME)=UPPER('%s') AND UPPER(PASSWORD)=UPPER('%s')"
                   % (user.replace("\\", ""), md5))
            err = sql_error(sql)
            if err:
                self._send(200, error_page_45(sql, err))
                return
        elif MODE == "vuln_noerr":
            # openSIS 5.x: escaped login queries never fail (no account matches), then
            # the failed-login path runs the raw MAX(SYEAR) query.
            sql = ("SELECT MAX(SYEAR) AS SYEAR FROM staff INNER JOIN staff_school_relationship "
                   "ssr USING(staff_id) WHERE UPPER(USERNAME)=UPPER('%s')" % user)
            if sql_error(sql):
                self._send(200, error_page_5x(sql))
                return
        self._send(200, LOGIN_PAGE.format(
            msg="<font color=red><b>Incorrect username or password. Please try again.</b></font>"))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
