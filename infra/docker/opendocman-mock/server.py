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

    def do_GET(self):
        u = urlsplit(self.path)
        if u.path == BASE + "/ajax_udf.php":
            self._send(200, ajax_udf(u.query))
        elif u.path in (BASE + "/", BASE + "/index.php"):
            self._send(200, "<html><head><title>OpenDocMan</title></head><body>"
                            "<form action=\"index.php\" method=\"post\">"
                            "<input name=\"frmuser\"><input name=\"frmpass\" type=\"password\">"
                            "</form></body></html>")
        else:
            self._send(404, "<h1>Not Found</h1>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
