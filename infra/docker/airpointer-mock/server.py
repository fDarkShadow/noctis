#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlparse
from mocklib import serve

# vuln: factory password kept. patched: password changed. catchall: any account gets the station data.
MODE = os.environ.get("AIRPOINTER_MODE", "patched")
STATION = ('<?xml version="1.0" encoding="UTF-8" standalone="true"?>\n<AirpointerStationInfoData>\n'
           '\t<Station_name>200700185</Station_name>\n\t<Product>AIRPOINTER</Product>\n'
           '\t<Protocol_Version>V2.01</Protocol_Version>\n</AirpointerStationInfoData>\n')


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlparse(self.path)
        if url.path != "/cgi-bin/stationinfo.cgi":
            return self._send(404, "Not found")
        q = parse_qs(url.query)
        factory = q.get("loginstring") == ["admin"] and q.get("user_pw") == ["1AQuality"]
        if MODE == "catchall" or (MODE == "vuln" and factory):
            return self._send(200, STATION, "text/xml")
        self._send(200, "Login failed")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
