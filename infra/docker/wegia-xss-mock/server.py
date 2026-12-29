#!/usr/bin/env python3
"""WeGIA pages affected by reflected XSS, modelled on releases 3.2.0 to 3.4.8."""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

# vuln | patched | escaped (parameter printed encoded) | php8 (empty reply without a session) | other
MODE = os.environ.get("WEGIA_MODE", "patched")
PREFIX = os.environ.get("WEGIA_PREFIX", "")
RELEASE = os.environ.get("WEGIA_RELEASE", "1736280000" if MODE in ("vuln", "php8") else "1754928000")

LOGIN = ('<title>WeGIA - Web Gerenciador Institucional</title>\n'
         '<form action="./html/login.php" method="POST"></form>\n')
ALERT = '<div class="alert alert-danger"><a href="#" class="close">&times;</a>{}</div>'
PAGES = {
    "/html/personalizacao_imagem.php": ("err", ALERT),
    "/html/alterar_senha.php": ("verificacao", "<script>\n\tvar verificacao = {};\n</script>"),
    "/html/geral/cargos.php": ("msg_e", '<div class="alert alert-danger" role="alert">\n{}\n</div>'),
    "/html/pet/adotantes/pre_cadastro_adotante.php": ("msg_e", '<div class="alert alert-danger">{}</div>'),
    "/html/geral/listar_permissoes.php": ("msg_e", '<div class="alert alert-danger" role="alert">\n{}</div>'),
    "/html/atendido/Cadastro_Atendido.php": ("cpf", '<input type="hidden" name="cpf" value="{}">'),
    "/html/socio/sistema/editar_socio.php": ("socio", '<input type="hidden" id="id_socio" name="id_socio" value="{}">'),
    "/html/geral/editar_permissoes.php": ("msg_c", '<div class="alert alert-success" role="alert">\n\t{}\n</div>'),
    "/html/funcionario/cadastro_funcionario.php": ("cpf", '<input id="cpf" name="cpf" value="{}" required>'),
    "/html/socio/sistema/tags.php": ("msg_e", '<div class="alert alert-danger" role="alert">\n\t{}\n</div>'),
    "/html/atendido/profile_familiar.php": ("id_dependente", '<script>\ndata = "id_dependente={}";\n</script>'),
    "/html/memorando/insere_despacho.php": ("sccs", '<div class="alert alert-success">{}</div>'),
    "/html/memorando/listar_despachos.php": ("id_memorando", '<script>\n\tvar id_memorando = {};\n</script>'),
}
# POST page: parameter printed depends on the "tipo" field of the form.
SELECTION = {
    "img": ("id", '<input type="number" name="id_campo" value="{}" readonly>'),
    "car": ("nome_car", '<input type="text" name="nome_car" value="{}" readonly>'),
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body="", headers=()):
        data = body.encode()
        self.send_response(code)
        for name, value in headers:
            self.send_header(name, value)
        self.send_header("Content-Type", "text/html; charset=UTF-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlsplit(self.path)
        if MODE == "other" or not url.path.startswith(PREFIX + "/"):
            return self._send(404, "Not found")
        path = url.path[len(PREFIX):]
        if path == "/index.php":
            return self._send(200, LOGIN)
        if path == "/.release":
            return self._send(200, RELEASE)
        if path not in PAGES:
            return self._send(404, "Not found")
        redirect = [("Location", "../index.php")]
        if MODE == "patched":
            return self._send(302, "", redirect)
        if MODE == "php8":
            return self._send(302, "", redirect)
        name, template = PAGES[path]
        value = parse_qs(url.query).get(name, [""])[0]
        if MODE != "vuln":
            value = html.escape(value)
        return self._send(302, template.format(value), redirect)

    def do_POST(self):
        url = urlsplit(self.path)
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("utf-8", "replace")
        if MODE == "other" or url.path != PREFIX + "/html/personalizacao_selecao.php":
            return self._send(404, "Not found")
        redirect = [("Location", "../index.php")]
        if MODE in ("patched", "php8"):
            return self._send(302, "", redirect)
        form = parse_qs(body)
        name, template = SELECTION.get(form.get("tipo", [""])[0], ("", ""))
        value = form.get(name, [""])[0] if name else ""
        if MODE != "vuln":
            value = html.escape(value)
        return self._send(302, template.format(value), redirect)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
