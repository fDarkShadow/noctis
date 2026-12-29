#!/usr/bin/env python3
"""WeGIA endpoints, modelled on releases 3.3.0 to 3.4.5."""
import html
import os
import re
import time
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer
from socketserver import ThreadingMixIn
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

# vuln | patched | other (another product) | slow (every reply is late) | catchall (passwd for any src)
MODE = os.environ.get("WEGIA_MODE", "patched")
PREFIX = os.environ.get("WEGIA_PREFIX", "")
VULN = MODE == "vuln"

LOGIN = ('<title>WeGIA - Web Gerenciador Institucional</title>\n'
         '<form action="./html/login.php" method="POST"></form>\n')


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body="", ct="text/html; charset=UTF-8", headers=()):
        data = body.encode()
        self.send_response(code)
        for name, value in headers:
            self.send_header(name, value)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _route(self, params):
        if MODE == "slow":
            time.sleep(8.2)
        path = urlsplit(self.path).path
        if MODE == "other" or not path.startswith(PREFIX + "/"):
            return self._send(404, "Not found")
        path = path[len(PREFIX):]
        # msg_c / .release modes for the XSS tests; unset leaves the other tests' behaviour alone.
        xss = os.environ.get("WEGIA_XSS")
        if xss and path in ("/html/home.php", "/html/geral/modulos_visiveis.php"):
            if xss == "empty":  # PHP 8 dies before printing for an anonymous visitor
                return self._send(302, "", headers=[("Location", "../index.php")])
            msg = parse_qs(urlsplit(self.path).query).get("msg_c", [""])[0]
            if xss == "stripped":  # FILTER_SANITIZE_STRING drops the tags
                msg = re.sub(r"<[^>]*>", "", msg)
            if xss == "escaped":
                msg = msg.replace("<", "&lt;").replace(">", "&gt;")
            css = "alert-danger alerta_c" if path == "/html/home.php" else "alert-success"
            return self._send(302, '<div class="alert %s" role="alert">\n\t\t%s\n</div>\n' % (css, msg),
                              headers=[("Location", "../index.php")])
        if path == "/index.php":
            erro = params.get("erro")
            if erro is None:
                return self._send(200, LOGIN)
            if not VULN:  # 3.4.5 encodes the parameter
                erro = html.escape(erro)
            return self._send(200, LOGIN + "<script>\n\tvar erro = '" + erro + "';\n</script>\n")
        if path == "/.release":
            release = os.environ.get("WEGIA_RELEASE", "1750194000" if VULN else "1751544000")
            return self._send(200, release, "text/plain")
        if path == "/html/socio/sistema/get_socios.php":
            if VULN and params.get("query") == "SELECT 1337*31337 AS noctisprobe":
                return self._send(200, '{"socios":[{"0":"41897569","noctisprobe":"41897569"}]}')
            return self._send(200, "")
        if path == "/controle/getProdutosPorAlmox.php":
            if VULN and params.get("almox") == "0 UNION SELECT 1337*31337,2,3,4,5":
                return self._send(200, '[{"0":"41897569","id_produto":"41897569","1":"2","codigo":"2"}]')
            return self._send(200, "" if not VULN else "[]")
        if path == "/dao/verificar_recursos_cargo.php" and VULN:
            if os.environ.get("WEGIA_OLD") and params.get("cargo") != "1":
                return self._send(200, "[]")  # releases without input validation
            if params.get("cargo") != "1":
                return self._send(400, '{"erro":"O id de um cargo deve ser um inteiro positivo maior ou igual a 1."}')
            return self._send(200, "[1,2,3,4,5,6,9,11,12]")
        if path == "/html/socio/sistema/get_relatorios_socios.php":
            if not VULN:  # 3.5.0: no session, no report
                return self._send(400, '{"erro":"O id da pessoa informado n\\u00e3o \\u00e9 v\\u00e1lido."}',
                                  "application/json; charset=utf-8")
            if params.get("status") == "-1":
                return self._send(200, "null")  # no member matches status -1
            return self._send(500)
        if path == "/assets/vendor/jquery-datatables/examples/resources/examples.php" and (VULN or MODE == "catchall"):
            passwd = "root:x:0:0:root:/root:/bin/bash\n"
            if MODE == "catchall":
                return self._send(200, passwd)
            src = params.get("src", "")
            if self.command == "POST" and re.search(r"scripts/[a-zA-Z_-]+\.php", src):
                return self._send(200, passwd if src.endswith("/../etc/passwd") else "")
            return self._send(200, "")
        if path == "/html/configuracao/debug_info.php":
            if VULN:
                branch = params.get("branch", "")
                sleep = re.search(r";sleep (\d+)", branch)
                if sleep:
                    time.sleep(min(int(sleep.group(1)), 10))
                url = re.search(r";curl .*?-o /dev/null (http://\S+)", branch)
                if url:
                    request = urllib.request.Request(url.group(1), headers={"User-Agent": "curl/8.5.0"})
                    try:
                        urllib.request.urlopen(request, timeout=5).close()
                    except OSError:
                        pass
            return self._send(302, "", headers=[("Location", "../../index.php")])
        return self._send(404, "Not found")

    def do_GET(self):
        query = urlsplit(self.path).query
        self._route({k: v[0] for k, v in parse_qs(query).items()})

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        body = self.rfile.read(length).decode("utf-8", "replace")
        # "&" separates fields; ";" belongs to the value.
        self._route({unquote(k): unquote(v.replace("+", " "))
                     for k, _, v in (pair.partition("=") for pair in body.split("&"))})


class Server(ThreadingMixIn, HTTPServer):
    daemon_threads = True


if __name__ == "__main__":
    serve(Handler, Server)
