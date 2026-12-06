#!/usr/bin/env python3
"""OpenDocMan mock — ajax_udf.php 'add_value' SQL injection (CVE-2014-1945).

OpenDocMan up to 1.2.7.1 runs `SELECT * FROM <add_value>` in ajax_udf.php
(no authentication) and prints column 2 of every returned row as an <option>
of the "primary type" drop-down; the onchange attribute of the <select>
reflects add_value as is.
  * 1.2.7.0 uses add_value untouched.
  * 1.2.7.1 strips every space from q / add_value and only runs the query when
    add_value has a third "_"-separated part.
  * 1.2.7.2 (fixed) only runs it when add_value names a table listed in odm_udf.

The SQL engine is emulated: only these FROM clauses are evaluated
  odm_udftbl_dept_primary                                 (the real UDF table)
  (SELECT 1,CONCAT(0x<hex>,<a>*<b>,0x<hex>))<alias>       (derived table)
  odm_user UNION SELECT 1,0x<hex>,3,4,5,6,7,8,9           (9-column UNION)
with spaces or /**/ comments between tokens; anything else is a SQL error
(no rows).

Modes (ODM_MODE):
  vuln       OpenDocMan 1.2.7.0.
  vuln_1271  OpenDocMan 1.2.7.1 (space stripping + third-part gate).
  patched    OpenDocMan 1.2.7.2 (table whitelist).
  reflect    patched, but the page echoes add_value raw (reflection trap).

OpenDocMan 1.2.5 login page modes (index.php, CVE-2009-3788 / -3789 / -3801):
  vuln_125       1.2.5: index.php echoes last_message raw before the page and
                 concatenates frmuser / frmpass into the login query; a SQL error
                 prints "Error in query: <query>. <MySQL error>" (die()).
  vuln_125_mq    1.2.5 with magic_quotes_gpc on: quotes in GET/POST arrive
                 backslash-escaped, so the login query cannot be broken (the
                 footer still shows v1.2.5; last_message is still echoed).
  vuln_125_my50  1.2.5 on MySQL 5.0, which has no EXTRACTVALUE() ("FUNCTION
                 ... does not exist"); quote errors still print.
  fixed_1252     1.2.5.2: GET/POST pass through cleanInput() (tags stripped) and
                 mysql_real_escape_string(); last_message is no longer echoed.
The login query is checked by a small MySQL lexer (string literals with \\ and
'' escapes, "-- " / "#" comments, parentheses); only EXTRACTVALUE(1,CONCAT(
0x7e,<a>*<b>)) is evaluated. The table holds admin / secret.
ODM_DIR (default "") is the install directory, e.g. "/opendocman".
"""
import os
import re
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve  # provided by noctis/py-mock-base

MODE = os.environ.get("ODM_MODE", "patched")
BASE = os.environ.get("ODM_DIR", "").rstrip("/")

UDF_TABLES = {"odm_udftbl_dept_primary": [("1", "Sales"), ("2", "Support")]}

_SP = r"(?:\s|/\*.*?\*/)+"
_SP0 = r"(?:\s|/\*.*?\*/)*"
_DERIVED = re.compile(
    r"^\(" + _SP0 + r"SELECT" + _SP + r"1" + _SP0 + r"," + _SP0
    + r"CONCAT\(" + _SP0 + r"0x([0-9a-f]+)" + _SP0 + r"," + _SP0 + r"(\d+)" + _SP0
    + r"\*" + _SP0 + r"(\d+)" + _SP0 + r"," + _SP0 + r"0x([0-9a-f]+)" + _SP0
    + r"\)" + _SP0 + r"\)" + _SP0 + r"(?:AS" + _SP + r")?[A-Za-z_][A-Za-z0-9_]*$",
    re.I | re.S,
)
_UNION = re.compile(
    r"^odm_user" + _SP + r"UNION" + _SP + r"SELECT" + _SP + r"1" + _SP0 + r","
    + _SP0 + r"0x([0-9a-f]+)" + _SP0 + r"((?:," + _SP0 + r"\d+" + _SP0 + r")*)$",
    re.I | re.S,
)


def select_from(add_value):
    """Rows of SELECT * FROM <add_value>, or None for a SQL error."""
    if add_value in UDF_TABLES:
        return UDF_TABLES[add_value]
    m = _DERIVED.match(add_value)
    if m:
        a, b = int(m.group(2)), int(m.group(3))
        val = bytes.fromhex(m.group(1)).decode("latin-1") + str(a * b) \
            + bytes.fromhex(m.group(4)).decode("latin-1")
        return [("1", val)]
    m = _UNION.match(add_value)
    if m and m.group(2).count(",") == 7:  # odm_user has 9 columns
        return [("1", "admin"), ("1", bytes.fromhex(m.group(1)).decode("latin-1"))]
    return None


def ajax_udf(query):
    qs = parse_qs(query, keep_blank_values=True)
    q = qs.get("q", [""])[0]
    add = qs.get("add_value", [""])[0]
    if MODE == "vuln_1271":
        q, add = q.replace(" ", ""), add.replace(" ", "")
    out = ['    <table border="0">\n        <tr>\n']
    if q != "" and add not in ("add", "edit"):
        parts = add.split("_")
        field = parts[2] if len(parts) > 2 else ""
        if MODE == "vuln":
            gate = True
        elif MODE == "vuln_1271":
            gate = add != "" and field != ""
        else:  # patched / reflect: whitelist of odm_udf table names
            gate = add != "" and field != "" and add in UDF_TABLES
        out.append("            <td>\n")
        if gate:
            rows = select_from(add)
            if rows is not None and q != "primary":
                out.append('<table><tr><th style="padding-left:39px;">Primary Type:</th>'
                           '<td><select name=primary_type class="required" '
                           "onchange=\"showdivs(this.value,'%s')\">" % add)
                out.append('<option value="0">Please select one</option>')
                for r in rows:
                    out.append("<option value=%s %s>%s</option>"
                               % (r[0], "selected" if r[0] == q else "", r[1]))
                out.append("</select></td></tr></table>")
            out.append('<table><tr bgcolor="83a9f7"><th>Delete?</th><th>Value</th></tr>'
                       '<tr><th align=right>New:</th><td><input type=textbox maxlength="16" '
                       'name="newvalue"></td></tr></table>')
        elif MODE == "reflect":
            out.append("<!-- add_value: %s -->" % add)
    out.append("    </tr>\n</table>")
    return "".join(out)


MODES_125 = ("vuln_125", "vuln_125_mq", "vuln_125_my50", "fixed_1252")

_XV = re.compile(r"EXTRACTVALUE\(\s*1\s*,\s*CONCAT\(\s*0x7e\s*,\s*(\d+)\s*\*\s*(\d+)\s*\)\s*\)", re.I)


def addslashes(v):
    return v.replace("\\", "\\\\").replace("'", "\\'").replace('"', '\\"')


def clean_input(v):
    """1.2.5.2 cleanInput(): strip script blocks, tags, style blocks, comments."""
    v = re.sub(r"<script[^>]*?>.*?</script>", "", v, flags=re.I | re.S)
    v = re.sub(r"<[\/\!]*?[^<>]*?>", "", v, flags=re.I | re.S)
    v = re.sub(r"<style[^>]*?>.*?</style>", "", v, flags=re.I | re.S)
    return re.sub(r"<![\s\S]*?--[ \t\n\r]*>", "", v)


def mysql_error(query):
    """MySQL error text for the login query, or None when it parses."""
    code, i, depth = [], 0, 0
    while i < len(query):
        c = query[i]
        if c == "#" or query.startswith("-- ", i):
            break
        if c == "'":
            j = i + 1
            while True:
                if j >= len(query):
                    return ("You have an error in your SQL syntax; check the manual that "
                            "corresponds to your MySQL server version for the right syntax "
                            "to use near '%s' at line 1" % query[i:][:80])
                if query[j] == "\\":
                    j += 2
                    continue
                if query[j] == "'":
                    if query[j + 1:j + 2] == "'":
                        j += 2
                        continue
                    break
                j += 1
            code.append("''")
            i = j + 1
            continue
        if c == "(":
            depth += 1
        elif c == ")":
            depth -= 1
        code.append(c)
        i += 1
    if depth != 0:
        return ("You have an error in your SQL syntax; check the manual that corresponds "
                "to your MySQL server version for the right syntax to use near '' at line 1")
    m = _XV.search("".join(code))
    if m:
        if MODE == "vuln_125_my50":
            return "FUNCTION odm.EXTRACTVALUE does not exist"
        return "XPATH syntax error: '~%d'" % (int(m.group(1)) * int(m.group(2)))
    return None


def login_page_125(last_message):
    version = "1.2.5.2" if MODE == "fixed_1252" else "1.2.5"
    head = "" if MODE == "fixed_1252" else last_message
    return (head + "\n<!--\n\n        index.php - displays a login form\n\n        -->\n"
            "<html>\n<head>\n<TITLE>Document Repository</TITLE>\n<basefont face=\"Verdana\">\n</head>\n"
            "<body bgcolor=\"White\">\n<form action=\"index.php\" method=\"post\">\n"
            "<tr><td>Username</td><td><input type=\"Text\" name=\"frmuser\" size=\"15\"></td></tr>\n"
            "<tr><td>Password</td><td><input type=\"password\" name=\"frmpass\" size=\"15\"></td></tr>\n"
            "<tr><td colspan=\"2\" align=\"CENTER\"><input type=\"Submit\" name=\"login\" value=\"Enter\"></td></tr>\n"
            "</form>\nWelcome to OpenDocMan.\n<p>\nLog in to begin using the system's powerful "
            "storage, publishing and revision control features.\n"
            "<div id=\"footer\"><a href=\"http://www.opendocman.com/\" target=\"_new\">"
            "OpenDocMan v%s</a><br /></div>\n</body>\n</html>\n" % version)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _redirect(self, location):
        self.send_response(302)
        self.send_header("Location", location)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", "0")
        self.end_headers()

    def _index_125(self, u, form):
        """OpenDocMan 1.2.5 / 1.2.5.2 index.php (GET page and POST login)."""
        get = {k: v[0] for k, v in parse_qs(u.query, keep_blank_values=True).items()}
        post = {k: v[0] for k, v in parse_qs(form, keep_blank_values=True).items()}
        if MODE == "vuln_125_mq":
            get = {k: addslashes(v) for k, v in get.items()}
            post = {k: addslashes(v) for k, v in post.items()}
        elif MODE == "fixed_1252":
            get = {k: addslashes(clean_input(v)) for k, v in get.items()}
            post = {k: addslashes(clean_input(v)) for k, v in post.items()}
        request = dict(get)
        request.update(post)
        head = "" if MODE == "fixed_1252" else request.get("last_message", "")
        if "login" not in post:
            self._send(200, login_page_125(request.get("last_message", "")))
            return
        user, pw = post.get("frmuser", ""), post.get("frmpass", "")
        if not re.match(r"[a-zA-Z0-9]", user):
            self._send(200, head + "<font color=red>The username or password was invalid. "
                              "Please try again.</font>")
            return
        query = ("SELECT id, username, password FROM user WHERE username = '%s' "
                 "AND password = password('%s')" % (user, pw))
        err = mysql_error(query)
        if err:
            self._send(200, head + "Error in query: %s. %s" % (query, err))
        elif user == "admin" and pw == "secret":
            self._redirect("out.php")
        else:
            self._redirect("error.php?ec=0")

    def do_GET(self, form=""):
        u = urlsplit(self.path)
        if MODE in MODES_125 and u.path in (BASE + "/", BASE + "/index.php"):
            self._index_125(u, form)
        elif u.path == BASE + "/ajax_udf.php":
            self._send(200, ajax_udf(u.query))
        elif u.path in (BASE + "/", BASE + "/index.php"):
            self._send(200, "<html><head><title>OpenDocMan</title></head><body>"
                            "<form action=\"index.php\" method=\"post\">"
                            "<input name=\"frmuser\"><input name=\"frmpass\" type=\"password\">"
                            "</form></body></html>")
        else:
            self._send(404, "<h1>Not Found</h1>")

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        self.do_GET(self.rfile.read(n).decode("latin-1") if n else "")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
