#!/usr/bin/env python3
"""Anyquery server, MySQL protocol (CVE-2026-54629). Modes (AQ_MODE): vuln, patched (sandbox), auth (password needed),
accept (answers OK and returns passwd to everything)."""
import os
import re
import socketserver

MODE = os.environ.get("AQ_MODE", "patched")
PASSWD = "root:x:0:0:root:/root:/bin/bash"
OK = b"\x00\x00\x00\x02\x00\x00\x00"


class Handler(socketserver.BaseRequestHandler):
    def send(self, seq, payload):
        self.request.sendall(len(payload).to_bytes(3, "little") + bytes([seq]) + payload)

    def recv(self):
        head = self.rfile.read(4)
        if len(head) < 4:
            return None
        return self.rfile.read(int.from_bytes(head[:3], "little"))

    def error(self, message):
        self.send(1, b"\xff\x51\x04#HY000" + message.encode())

    def rows(self, value):
        self.send(1, b"\x01")
        self.send(2, b"\x03def\x04main\x00\x00\x03log\x00\x0c!\x00\xff\xff\x00\x00\xfd\x00\x00\x00\x00\x00")
        self.send(3, b"\xfe\x00\x00\x00\x00")
        self.send(4, bytes([len(value)]) + value.encode())
        self.send(5, b"\xfe\x00\x00\x00\x00")

    def handle(self):
        self.rfile = self.request.makefile("rb")
        self.send(0, b"\n8.0.30\x00\x01\x00\x00\x00abcdefgh\x00\x0f\xa2\xff\x00\x00;\x01\x15" + b"\x00" * 10
                  + b"ijklmnopqrst\x00mysql_native_password\x00")
        if self.recv() is None:
            return
        self.send(2, b"\xfemysql_native_password\x00abcdefghijklmnopqrst\x00")
        if self.recv() is None:
            return
        if MODE == "auth":
            return self.send(4, b"\xff\x15\x04#28000Access denied")
        self.send(4, OK)
        tables = {}
        while True:
            payload = self.recv()
            if not payload or payload[0] != 3:
                return
            sql = payload[1:].decode("utf-8", "replace")
            create = re.match(r"CREATE VIRTUAL TABLE (\S+) USING log_reader\('(.*)'\)$", sql)
            select = re.match(r"SELECT \* FROM (\S+) LIMIT 20$", sql)
            if MODE == "accept":
                self.rows(PASSWD) if select else self.send(1, OK)
            elif create:
                name, path = create.groups()
                if MODE != "vuln":
                    self.error('unknown error: failed to open the file: sandbox: access to "%s" is not allowed' % path)
                elif path != "/etc/passwd":
                    self.error("unknown error: failed to open the file: no such file or directory")
                else:
                    tables[name] = PASSWD
                    self.send(1, OK)
            elif select and select.group(1) in tables:
                self.rows(tables[select.group(1)])
            elif sql.startswith("DROP TABLE ") and tables.pop(sql[11:], None):
                self.send(1, OK)
            else:
                self.error("unknown error: no such table")


if __name__ == "__main__":
    socketserver.ThreadingTCPServer.allow_reuse_address = True
    socketserver.ThreadingTCPServer(("0.0.0.0", int(os.environ.get("AQ_PORT", "8070"))), Handler).serve_forever()
