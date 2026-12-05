#!/usr/bin/env python3
"""Construtiva CIS Manager mock — CVE-2014-3749 (lembrarlogin.asp email SQLi).

Classic ASP + ADO over the "Microsoft OLE DB Provider for SQL Server", which
prints database errors into the page. The CMS is installed under /autenticar.

CIS_MODE=vuln      email is concatenated into
                   "SELECT ... FROM usuarios WHERE email='<x>'".
CIS_MODE=patched   quotes are doubled (escaped) → the query always parses.
CIS_DB=mssql       (default) SQL Server 2005+: an unbalanced quote gives
                   "Unclosed quotation mark" (80040e14) and
                   OR 1=CONVERT(int,'<m>'+CAST(<a>*<b> AS varchar(20)))
                   gives the conversion error quoting '<m><a*b>' (80040e07).
CIS_DB=noconv      the page shows the provider/error-code header of a
                   conversion error but not its message → only the
                   quote-error branch applies.
CIS_DB=always_error  not CIS Manager's bug: a page that answers every value
                   with the 80040e14 error page echoing the input (canned
                   error) → must give no finding.
CIS_PARAM=form     (default) the page reads Request.Form("email") (the
                   advisory's POST parameter).
CIS_PARAM=query    the page reads Request.QueryString("email") (the GET the
                   reference check sends).
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs

from mocklib import serve

VULN_MODE = os.environ.get("CIS_MODE", "patched") == "vuln"
DB = os.environ.get("CIS_DB", "mssql")
PARAM = os.environ.get("CIS_PARAM", "form")
BASE = "/autenticar"

PROVIDER = "Microsoft OLE DB Provider for SQL Server"

CONVERT_RE = re.compile(
    r"^[^']*' OR 1=CONVERT\(int,'([A-Za-z0-9]+)'\+CAST\((\d+)\*(\d+) AS varchar\(20\)\)\)--$"
)

LOGIN_PAGE = (
    "<html><head><title>CIS Manager - Autenticação</title></head><body>"
    "<form method=\"post\" action=\"login.asp\">Usuário: <input name=\"login\"> "
    "Senha: <input type=\"password\" name=\"senha\"> <input type=\"submit\" value=\"Entrar\">"
    "</form><p><a href=\"lembrarlogin.asp\">Esqueci minha senha</a></p>"
    "<p class=\"rodape\">CIS Manager &copy; <a href=\"http://www.construtiva.com.br/\">"
    "Construtiva Internet Software</a></p></body></html>"
)


def page(inner):
    return ("<html><head><title>CIS Manager - Lembrar senha</title></head><body>"
            "<h2>Lembrar senha</h2>" + inner + "</body></html>")


def ado_error(code, msg):
    body = ("<font face=\"Arial\" size=2>\r\n<p>%s</font> <font face=\"Arial\" size=2>"
            "error '%s'</font>\r\n" % (PROVIDER, code))
    if msg:
        body += "<p>\r\n<font face=\"Arial\" size=2>%s</font>\r\n" % msg
    body += ("<p>\r\n<font face=\"Arial\" size=2>%s/lembrarlogin.asp</font>"
             "<font face=\"Arial\" size=2>, line 31</font>" % BASE)
    return body


def run_query(email):
    """Page body for email=<email> as the vuln build renders it."""
    if DB == "always_error":
        return 500, ado_error("80040e14", "Invalid input: %s" % email)
    m = CONVERT_RE.match(email)
    if m:
        if DB == "noconv":
            return 500, ado_error("80040e07", "")
        value = m.group(1) + str(int(m.group(2)) * int(m.group(3)))
        return 500, ado_error(
            "80040e07",
            "Conversion failed when converting the varchar value '%s' to data type int."
            % value)
    if email.count("'") % 2 == 1:
        tail = email[email.rfind("'") + 1:]
        return 500, ado_error(
            "80040e14",
            "Unclosed quotation mark after the character string '%s'." % tail)
    return 200, page("<p>E-mail n&atilde;o cadastrado.</p>")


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

    def _handle(self, form):
        url = urlsplit(self.path)
        path = url.path.lower()
        if path == BASE + "/login.asp":
            self._send(200, LOGIN_PAGE)
            return
        if path != BASE + "/lembrarlogin.asp":
            self._send(404, "Not found", "text/plain")
            return
        src = form if PARAM == "form" else url.query
        email = parse_qs(src, keep_blank_values=True).get("email", [None])[0]
        if email is None:
            self._send(200, page("<form method=\"post\">E-mail: <input name=\"email\"></form>"))
            return
        if VULN_MODE:
            status, body = run_query(email)
        else:
            # Patched: the value is escaped, the query always parses.
            status, body = 200, page("<p>E-mail n&atilde;o cadastrado.</p>")
        self._send(status, body)

    def do_GET(self):
        self._handle("")

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        form = self.rfile.read(length).decode("latin-1") if length else ""
        self._handle(form)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
