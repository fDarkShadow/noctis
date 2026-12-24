#!/usr/bin/env python3
"""TCMAN GIM PDAWebService mock. TCMAN_GIM_MODE: vuln | patched | echo."""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from xml.sax.saxutils import escape, unescape

from mocklib import serve

MODE = os.environ.get("TCMAN_GIM_MODE", "patched")
NS = "http://tempuri.org/"
PATH = "/GIMWeb/WS/PDAWebService.asmx"
OPS = {
    "ValidateUserAndWS": ["User", "Password"],
    "ValidateUserAndGetData": ["User", "Password"],
    "GetLastDatePasswordChange": ["username"],
    "createNotificationAndroid": ["Sender", "email", "message"],
    "updatePassword": ["User", "email", "password"],
}


def wsdl():
    elements = ""
    for op, params in OPS.items():
        fields = "".join(
            f'<s:element minOccurs="0" maxOccurs="1" name="{p}" type="s:string" />' for p in params
        )
        elements += (
            f'<s:element name="{op}"><s:complexType><s:sequence>{fields}'
            "</s:sequence></s:complexType></s:element>"
        )
    return (
        '<?xml version="1.0" encoding="utf-8"?>'
        '<wsdl:definitions xmlns:wsdl="http://schemas.xmlsoap.org/wsdl/" '
        f'xmlns:s="http://www.w3.org/2001/XMLSchema" targetNamespace="{NS}">'
        f'<wsdl:types><s:schema targetNamespace="{NS}">{elements}</s:schema></wsdl:types>'
        '<wsdl:service name="PDAWebService" /></wsdl:definitions>'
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

    def _send(self, code, body, ct="text/xml; charset=utf-8"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path == PATH + "?WSDL":
            self._send(200, wsdl())
        else:
            self._send(404, "Not found", "text/plain")

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", 0))).decode("utf-8", "replace")
        action = self.headers.get("SOAPAction", "").strip('"')
        op = action[len(NS):] if action.startswith(NS) else ""
        if self.path != PATH or op not in OPS:
            self._send(404, "Not found", "text/plain")
            return
        values = [unescape(v) for p in OPS[op] for v in re.findall(f"<{p}>([^<]*)</{p}>", body)]
        quoted = next((v for v in values if v.count("'") % 2), None)
        if MODE == "echo":
            # Reflects the request without any database error.
            self._send(500, envelope(f"<soap:Fault><faultstring>{escape(body)}</faultstring></soap:Fault>"))
        elif MODE == "vuln" and quoted is not None:
            tail = quoted.split("'", 1)[1].strip()
            message = (
                "System.Web.Services.Protocols.SoapException: Server was unable to process request. "
                f"---&gt; System.Data.SqlClient.SqlException: Incorrect syntax near '{escape(tail)}'.\r\n"
                "Unclosed quotation mark after the character string ''."
            )
            self._send(
                500,
                envelope(
                    "<soap:Fault><faultcode>soap:Server</faultcode>"
                    f"<faultstring>{message}</faultstring></soap:Fault>"
                ),
            )
        else:
            self._send(200, envelope(f'<{op}Response xmlns="{NS}"><{op}Result>false</{op}Result></{op}Response>'))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
