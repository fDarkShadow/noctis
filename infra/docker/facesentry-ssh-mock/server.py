#!/usr/bin/env python3
"""FaceSentry SSH mock.

LOT_MODE: vuln (wwwuser/123456 accepted, `id` answers wwwuser) | patched (refused)
          | other (a host that accepts any password; `id` answers another account)
"""
import os
import socket
import threading

import paramiko

MODE = os.environ.get("LOT_MODE", "patched")
KEY = paramiko.RSAKey.generate(2048)
ID = {
    "vuln": b"uid=1001(wwwuser) gid=1001(wwwuser) groups=1001(wwwuser),27(sudo)\n",
    "other": b"uid=0(root) gid=0(root) groups=0(root)\n",
}


class Server(paramiko.ServerInterface):
    def check_auth_password(self, username, password):
        if MODE == "other" or (MODE == "vuln" and (username, password) == ("wwwuser", "123456")):
            return paramiko.AUTH_SUCCESSFUL
        return paramiko.AUTH_FAILED

    def get_allowed_auths(self, username):
        return "password"

    def check_channel_request(self, kind, chanid):
        return paramiko.OPEN_SUCCEEDED

    def check_channel_exec_request(self, channel, command):
        def reply():
            try:
                channel.sendall(ID.get(MODE, b""))
                channel.send_exit_status(0)
            finally:
                channel.close()
        threading.Timer(0.1, reply).start()
        return True


def handle(conn):
    try:
        transport = paramiko.Transport(conn)
        transport.add_server_key(KEY)
        transport.start_server(server=Server())
        transport.join(30)
    except Exception:
        pass
    finally:
        conn.close()


if __name__ == "__main__":
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("0.0.0.0", int(os.environ.get("LOT_PORT", "22"))))
    s.listen(16)
    while True:
        c, _ = s.accept()
        threading.Thread(target=handle, args=(c,), daemon=True).start()
