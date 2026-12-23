#!/usr/bin/env python3
"""MOOSDB: binary protocol on 9000 and the database web server on 80/443."""
import os
import struct
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from socketserver import StreamRequestHandler, ThreadingTCPServer
from mocklib import serve

VULN_MODE = os.environ.get("MOOS_MODE", "patched") == "vuln"
# "other": an unrelated service on every port.
VARIANT = os.environ.get("MOCK_VARIANT", "")
PROTOCOL = b"ELKS CAN'T DANCE 2/8/10".ljust(32, b"\0")


def string(value):
    data = value.encode()
    return struct.pack("<i", len(data)) + data


def message(kind, key, value):
    body = struct.pack("<i", -2) + kind + b"S" + string("MOOSDB_#1") + string("") + string("#1") + string(key)
    body += struct.pack("<ddd", 0, 0, 0) + string(value)
    return struct.pack("<i", len(body) + 4) + body


def packet(*messages):
    body = b"".join(messages)
    return struct.pack("<ii", len(body) + 9, len(messages)) + b"\0" + body


class Moos(StreamRequestHandler):
    def read_packet(self):
        head = self.rfile.read(4)
        if len(head) < 4:
            return b""
        return head + self.rfile.read(max(0, struct.unpack("<i", head)[0] - 4))

    def handle(self):
        if VARIANT == "other":
            self.wfile.write(b"220 service ready\r\n")
            return
        if self.rfile.read(32) != PROTOCOL or not self.read_packet():
            return
        self.wfile.write(packet(message(b"W", "", "asynchronous") + b"", message(b"N", "hostname=mock", "")))
        self.wfile.flush()
        # Only a subscription to DB_RWSUMMARY (message type R) is answered.
        request = self.read_packet()
        if request[17:18] != b"R" or b"DB_RWSUMMARY" not in request:
            return
        # Only a pAntler follower ("headless") subscribes to MISSION_FILE; the launching one does not.
        antler = "Antler{field1}=MISSION_FILE&" if VULN_MODE else "Antler{shoreside}=ANTLER_STATUS&MISSION_FILE"
        self.wfile.write(packet(message(b"N", "DB_RWSUMMARY", antler + ",DBWebServer=&,pHelm=MISSION_FILE_NAME&NAV_X")))


class Web(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=ISO-8859-1")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if VARIANT == "other" or self.path != "/":
            return self._send(200, "<html><title>Device</title><body>Welcome</body></html>")
        if not VULN_MODE:
            return self._send(401, "<html><title>MOOSDB</title><body>Authentication required</body></html>")
        self._send(200, '<HTML ><HEAD ><TITLE >MOOSDB\r\n</TITLE>\r\n</HEAD>\r\n<BODY ><H1 ALIGN=middle>Contents of MOOSDB : localhost:9000</H1>\r\n'
                        '<FORM action=\'/\'>\r\n<TD ><input name=VariableToPoke></TD>\r\n<TD ><input name=NewValue></TD>\r\n'
                        '<TD ><input type=submit name=DoPoke value=Poke></TD>\r\n</FORM></BODY></HTML>\r\n')


class Server(ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


if __name__ == "__main__":
    db = Server(("0.0.0.0", int(os.environ.get("MOOS_PORT", "9000"))), Moos)
    threading.Thread(target=db.serve_forever, daemon=True).start()
    serve(Web, HTTPServer)
