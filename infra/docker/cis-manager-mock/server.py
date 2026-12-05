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

CVE-2014-2847 (site front page, default.asp TroncoID SQLi) — the public site
lives under CIS_SITE_BASE (default /site, the advisory's ./site/ path):
CIS_MODE=vuln      TroncoID is concatenated into
                   "SELECT ... FROM troncos WHERE TroncoID=<x>" (numeric).
CIS_MODE=patched   TroncoID goes through CLng() → a non-numeric value just
                   shows the front page, no SQL error.
CIS_TRONCO_CTX=string  the vuln page quotes the value instead:
                   "... WHERE TroncoID='<x>'".
CIS_TRONCO_CTX=orderby  the value lands in "... ORDER BY <x>" (only the bare
                   CONVERT expression parses; a large number is an error).
CIS_DB modes above apply to this page too.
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
SITE_BASE = os.environ.get("CIS_SITE_BASE", "/site")
TRONCO_CTX = os.environ.get("CIS_TRONCO_CTX", "numeric")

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


# Numeric context: the bare expression; quoted context: closed quote + string
# concatenation, balanced so no comment is needed.
TRONCO_NUM_RE = re.compile(
    r"^CONVERT\(int,'([A-Za-z0-9]+)'\+CAST\((\d+)\*(\d+) AS varchar\(20\)\)\)$"
)
TRONCO_STR_RE = re.compile(
    r"^1'\+CONVERT\(varchar\(30\),CONVERT\(int,'([A-Za-z0-9]+)'\+CAST\((\d+)\*(\d+)"
    r" AS varchar\(20\)\)\)\)\+'$"
)

SITE_PAGE = (
    "<html><head><title>CIS Manager</title></head><body>"
    "<div id=\"menu\"><a href=\"default.asp?TroncoID=1\">In&iacute;cio</a> "
    "<a href=\"default.asp?TroncoID=2\">Not&iacute;cias</a></div>"
    "<div id=\"conteudo\">%s</div>"
    "<p class=\"rodape\">Powered by <b>CIS Manager</b> - "
    "<a href=\"http://www.construtiva.com.br/\">Construtiva</a></p></body></html>"
)


def site_error(code, msg):
    body = ("<font face=\"Arial\" size=2>\r\n<p>%s</font> <font face=\"Arial\" size=2>"
            "error '%s'</font>\r\n" % (PROVIDER, code))
    if msg:
        body += "<p>\r\n<font face=\"Arial\" size=2>%s</font>\r\n" % msg
    body += ("<p>\r\n<font face=\"Arial\" size=2>%s/default.asp</font>"
             "<font face=\"Arial\" size=2>, line 48</font>" % SITE_BASE)
    return body


def run_tronco(tid):
    """Page for default.asp?TroncoID=<tid> as the vuln build renders it."""
    if DB == "always_error":
        return 500, site_error("80040e14", "Invalid input: %s" % tid)
    # Each CONVERT payload only parses in its own context.
    m = (TRONCO_STR_RE if TRONCO_CTX == "string" else TRONCO_NUM_RE).match(tid)
    if m:
        if DB == "noconv":
            return 500, site_error("80040e07", "")
        value = m.group(1) + str(int(m.group(2)) * int(m.group(3)))
        return 500, site_error(
            "80040e07",
            "Conversion failed when converting the varchar value '%s' to data type int."
            % value)
    if TRONCO_CTX == "string":
        if "'" in tid:
            tail = tid[tid.find("'") + 1:].split("'")[0]
            return 500, site_error("80040e14", "Incorrect syntax near '%s'." % tail)
        return 200, SITE_PAGE % "<p>P&aacute;gina n&atilde;o encontrada.</p>"
    if TRONCO_CTX == "orderby":
        # "... ORDER BY <x>": a large position number is an error too.
        if tid.isdigit() and 1 <= int(tid) <= 3:
            return 200, SITE_PAGE % "<h2>Not&iacute;cias</h2>"
        if tid.isdigit():
            return 500, site_error(
                "80040e14",
                "The ORDER BY position number %s is out of range of the number of"
                " items in the select list." % tid)
        return 500, site_error("80040e14", "Incorrect syntax near '%s'." % tid)
    if "'" in tid:
        if tid.count("'") % 2 == 1:
            tail = tid[tid.rfind("'") + 1:]
            return 500, site_error(
                "80040e14",
                "Unclosed quotation mark after the character string '%s'." % tail)
        return 500, site_error("80040e14", "Incorrect syntax near '%s'." % tid)
    if not tid.isdigit():
        return 500, site_error("80040e14", "Incorrect syntax near '%s'." % tid)
    return 200, SITE_PAGE % "<p>P&aacute;gina n&atilde;o encontrada.</p>"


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
        if path in (SITE_BASE + "/", SITE_BASE + "/default.asp"):
            tid = parse_qs(url.query, keep_blank_values=True).get("TroncoID", [None])[0]
            if tid is None or not VULN_MODE:
                # Patched: CLng(TroncoID) — a non-numeric value never reaches SQL.
                self._send(200, SITE_PAGE % "<h2>Bem-vindo</h2>")
                return
            status, body = run_tronco(tid)
            self._send(status, body)
            return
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
