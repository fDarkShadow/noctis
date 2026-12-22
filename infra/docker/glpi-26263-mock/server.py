#!/usr/bin/env python3
# Mock of the static JavaScript files GLPI serves, CVE-2026-26263. Import lines and method
# names copied from the release tarballs.
# GLPI_MODE: vuln (11.0.5) | patched (11.0.6) | other (no GLPI files)
# GLPI_RELEASE: overrides the release of the vuln mode ("11.0.1"); GLPI_DIR: URL prefix.
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("GLPI_MODE", "patched")
RELEASE = os.environ.get("GLPI_RELEASE", "11.0.5" if MODE == "vuln" else "11.0.6")
DIR = os.environ.get("GLPI_DIR", "")
HEAD = "/**\n * GLPI - Gestionnaire Libre de Parc Informatique\n */\n"


def files():
    old = RELEASE in ("11.0.0", "11.0.1")
    private = "#" if old else ""
    out = {
        "EditorController.js": HEAD + "export class GlpiFormEditorController {\n"
        "    %ssetQuestionTypeSpecificLoadingState(question, isLoading) {}\n}\n" % private,
    }
    if not old:
        base = "./" if RELEASE < "11.0.6" and len(RELEASE) == 6 else "/js/modules/Forms/"
        out["DestinationAccordionController.js"] = (
            HEAD
            + 'import { GlpiFormDestinationAutoConfigController } from "%sDestinationAutoConfigController.js";\n' % base
            + "export class GlpiFormDestinationAccordionController {}\n")
    return out


class Base(BaseHTTPRequestHandler):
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

    def _body(self):
        return self.rfile.read(int(self.headers.get("Content-Length", 0))).decode("latin-1")

    def _404(self):
        self._send(404, "<html><body><h1>404 Not Found</h1></body></html>")


class Handler(Base):
    def do_GET(self):
        prefix = DIR + "/js/modules/Forms/"
        if MODE != "other" and self.path.startswith(prefix) and self.path[len(prefix):] in files():
            return self._send(200, files()[self.path[len(prefix):]], "application/javascript")
        self._404()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
