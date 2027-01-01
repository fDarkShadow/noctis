#!/usr/bin/env python3
"""TCMAN GIM PDAWebService UnlockUser mock. TCMAN_GIM_MODE: vuln | patched | uniform | numeric | absent."""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("TCMAN_GIM_MODE", "patched")
NS = "http://tempuri.org/"
PATH = "/GIMWeb/WS/PDAWebService.asmx"


def wsdl():
    op = "OtherOperation" if MODE == "absent" else "UnlockUser"
    kind = "int" if MODE == "numeric" else "string"
    return (
        '<?xml version="1.0" encoding="utf-8"?>'
        '<wsdl:definitions xmlns:wsdl="http://schemas.xmlsoap.org/wsdl/" '
        f'xmlns:s="http://www.w3.org/2001/XMLSchema" targetNamespace="{NS}">'
        f'<wsdl:types><s:schema targetNamespace="{NS}">'
        f'<s:element name="{op}"><s:complexType><s:sequence>'
        f'<s:element minOccurs="0" maxOccurs="1" name="userId" type="s:{kind}" />'
        '<s:element minOccurs="0" maxOccurs="1" name="newPassword" type="s:string" />'
        '</s:sequence></s:complexType></s:element>'
        f'<s:element name="{op}Response" />'
        '</s:schema></wsdl:types><wsdl:service name="PDAWebService" /></wsdl:definitions>'
    )


def envelope(inner):
    return (
        '<?xml version="1.0" encoding="utf-8"?>'
        '<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/">'
        f"<soap:Body>{inner}</soap:Body></soap:Envelope>"
    )


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path == PATH + "?WSDL":
            return self._send(200, wsdl(), "text/xml")
        self._send(404, "Not found")

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", 0))).decode("utf-8", "replace")
        action = self.headers.get("SOAPAction", "").strip('"')
        user = re.search(r"<userId>([^<]*)</userId>", body)
        if self.path != PATH or action != NS + "UnlockUser" or not user:
            return self._send(404, "Not found")
        if MODE == "patched":
            return self._send(401, "Unauthorized")
        result = "No se ha podido completar la operacion" if MODE == "uniform" else "El usuario no existe"
        self._send(200, envelope(f'<UnlockUserResponse xmlns="{NS}"><UnlockUserResult>{result}</UnlockUserResult></UnlockUserResponse>'), "text/xml")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
