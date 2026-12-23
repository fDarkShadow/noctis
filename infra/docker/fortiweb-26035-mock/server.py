#!/usr/bin/env python3
"""FortiWeb CLI over SSH mock (CVE-2026-26035).

FORTIWEB_MODE
  vuln     any user name and password opens a session (RADIUS wildcard).
  patched  random credentials are refused.
  other    another host that accepts any login but is not a FortiWeb.
"""
import os
import socket
import threading
import time

import paramiko

MODE = os.environ.get("FORTIWEB_MODE", "patched")
KEY = paramiko.RSAKey.generate(2048)
STATUS = b"International Version:FortiWeb-VM 7.6.6,build1100(GA),250101\r\nSerial-Number:      FVVM000000000000\r\n"


def send_reply(channel, reply):
    try:
        time.sleep(0.1)
        channel.sendall(reply)
        channel.send_exit_status(0)
    except OSError:
        pass
    finally:
        channel.close()


class SshServer(paramiko.ServerInterface):
    def check_auth_password(self, username, password):
        return paramiko.AUTH_FAILED if MODE == "patched" else paramiko.AUTH_SUCCESSFUL

    def get_allowed_auths(self, username):
        return "password"

    def check_channel_request(self, kind, chanid):
        if kind == "session":
            return paramiko.OPEN_SUCCEEDED
        return paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED

    def check_channel_exec_request(self, channel, command):
        ok = MODE != "other" and command == b"get system status"
        reply = STATUS if ok else b"sh: get: not found\n"
        threading.Thread(target=send_reply, args=(channel, reply), daemon=True).start()
        return True


def handle(conn):
    transport = paramiko.Transport(conn)
    transport.add_server_key(KEY)
    try:
        transport.start_server(server=SshServer())
        while transport.is_active():
            time.sleep(0.2)
    except (OSError, EOFError, paramiko.SSHException):
        pass
    finally:
        transport.close()


if __name__ == "__main__":
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("0.0.0.0", int(os.environ.get("SSH_PORT", "22"))))
    srv.listen(20)
    while True:
        conn, _ = srv.accept()
        threading.Thread(target=handle, args=(conn,), daemon=True).start()
