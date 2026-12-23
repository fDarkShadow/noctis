#!/usr/bin/env python3
"""IDC SFX2100 satellite receiver mock: FTP (21), SSH (22) and SNMP (161/udp).

SFX_MODE
  vuln     monitor/12345 and user/12345 over SSH, xd/xd over FTP, community "private" writable.
  patched  both accounts are refused and SNMP ignores "private".
  other    another host that happens to accept the same logins and community:
           `id` answers a different account, FTP answers SIZE for any path and
           XDTerminal does not exist. No finding is expected.
"""
import os
import re
import socket
import threading
import time

import paramiko

MODE = os.environ.get("SFX_MODE", "patched")
OPEN = MODE in ("vuln", "other")


# ------------------------------------------------------------------------ FTP
def ftp_handle(conn):
    f = conn.makefile("rb")
    user, logged = "", False
    try:
        conn.sendall(b"220 (vsFTPd 2.0.4)\r\n")
        for raw in f:
            cmd, _, arg = raw.decode("latin-1").strip().partition(" ")
            cmd = cmd.upper()
            if cmd == "USER":
                user = arg
                reply = "331 Please specify the password."
            elif cmd == "PASS":
                logged = OPEN and user == "xd" and arg == "xd"
                reply = "230 Login successful." if logged else "530 Login incorrect."
            elif cmd == "QUIT":
                conn.sendall(b"221 Goodbye.\r\n")
                break
            elif not logged:
                reply = "530 Please login with USER and PASS."
            elif cmd == "TYPE":
                reply = "200 Switching to Binary mode."
            elif cmd == "SIZE":
                found = MODE == "other" or arg == "/home/xd/terminal/XDTerminal"
                reply = "213 16770" if found else "550 Could not get file size."
            else:
                reply = "502 Command not implemented."
            conn.sendall((reply + "\r\n").encode())
    except OSError:
        pass
    finally:
        conn.close()


# ------------------------------------------------------------------------ SSH
def send_reply(channel, reply):
    try:
        channel.sendall(reply)
        channel.send_exit_status(0)
    except OSError:
        pass
    finally:
        channel.close()


class SshServer(paramiko.ServerInterface):
    def check_auth_password(self, username, password):
        if OPEN and username == "monitor" and password == "12345":
            return paramiko.AUTH_SUCCESSFUL
        if OPEN and username == "user" and password == "12345":
            self.user = "user"
            return paramiko.AUTH_SUCCESSFUL
        return paramiko.AUTH_FAILED

    def get_allowed_auths(self, username):
        return "password"

    def check_channel_request(self, kind, chanid):
        if kind == "session":
            return paramiko.OPEN_SUCCEEDED
        return paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED

    def check_channel_exec_request(self, channel, command):
        uid = 601 if MODE == "vuln" else 1001
        out = "uid=%d(monitor) gid=%d(monitor) groups=%d(monitor)\n" % (uid, uid, uid)
        reply = out.encode() if command == b"id" else b"IDC>: not allowed\n"
        if getattr(self, "user", "") == "user" and os.environ.get("SFX_USER_SHELL") != "restricted":
            # `other` hosts have the account but not the receiver's program.
            out = "uid=602(user) gid=602(user) groups=602(user)\n"
            if MODE == "vuln" and b"/home/xd/terminal/XDTerminal && echo" in command:
                out += "NOCTIS%d-SFX\n" % (1337 * 7331)
            reply = out.encode()
        if os.environ.get("SFX_USER_SHELL") == "switch":
            reply = b"% Invalid input\nCore-IDC>\n<IDC>\n"
        # Answer after this handler returns, so the exec request is acknowledged
        # before the channel carries data and closes.
        threading.Timer(0.2, send_reply, args=(channel, reply)).start()
        return True


def ssh_handle(conn, key):
    transport = paramiko.Transport(conn)
    transport.add_server_key(key)
    try:
        transport.start_server(server=SshServer())
        channel = transport.accept(20)  # keep a reference: paramiko's is weak
        if channel is not None:
            time.sleep(1)
    except Exception:
        pass
    finally:
        transport.close()


# ----------------------------------------------------------------------- SNMP
def enc_len(n):
    if n < 0x80:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(b)]) + b


def tlv(tag, content):
    return bytes([tag]) + enc_len(len(content)) + content


def read_tlv(buf, i):
    tag, first = buf[i], buf[i + 1]
    j, n = i + 2, first
    if first & 0x80:
        nb = first & 0x7F
        n = int.from_bytes(buf[j:j + nb], "big")
        j += nb
    return tag, buf[j:j + n], j + n


EXTEND = bytes([0x2B, 6, 1, 4, 1, 0xBF, 0x08, 1, 3, 2])  # 1.3.6.1.4.1.8072.1.3.2
ROWS = {}


def run(args):
    """Emulate the two shell constructs the test uses."""
    out = ""
    m = re.search(r"echo (\w+)\$\(\((\d+)\*(\d+)\)\)", args)
    if m:
        out = m.group(1) + str(int(m.group(2)) * int(m.group(3)))
    m = re.search(r"test -f (\S+)&&echo ([\w-]+)", args)
    if m and MODE == "vuln" and m.group(1) == "/home/xd/terminal/XDTerminal":
        out += m.group(2)
    return out


def snmp_reply(data):
    _, seq, _ = read_tlv(data, 0)
    _, version, i = read_tlv(seq, 0)
    _, community, i = read_tlv(seq, i)
    if not OPEN or community != b"private":
        return None
    ptag, pdu, _ = read_tlv(seq, i)
    _, reqid, j = read_tlv(pdu, 0)
    _, _, j = read_tlv(pdu, j)
    _, _, j = read_tlv(pdu, j)
    _, vbl, _ = read_tlv(pdu, j)
    binds, k = [], 0
    while k < len(vbl):
        _, vb, k = read_tlv(vbl, k)
        _, oid, m = read_tlv(vb, 0)
        vtag, val, _ = read_tlv(vb, m)
        binds.append((oid, vtag, val))
    out = b""
    for oid, vtag, val in binds:
        tail = oid[len(EXTEND):]
        table, column, index = tail[0], tail[2], tail[3:]
        value = tlv(vtag, val)
        if ptag == 0xA3 and table == 2:
            if column == 21 and val == b"\x06":
                ROWS.pop(index, None)
            elif column == 3:
                ROWS[index] = val.decode("latin-1")
        elif ptag == 0xA0 and table == 3:
            value = tlv(0x04, run(ROWS[index]).encode()) if index in ROWS else tlv(0x81, b"")
        out += tlv(0x30, tlv(0x06, oid) + value)
    zero = tlv(0x02, b"\x00")
    resp = tlv(0xA2, tlv(0x02, reqid) + zero + zero + tlv(0x30, out))
    return tlv(0x30, tlv(0x02, version) + tlv(0x04, community) + resp)


def snmp_serve(sock):
    while True:
        data, addr = sock.recvfrom(65535)
        try:
            reply = snmp_reply(data)
        except Exception:
            continue
        if reply:
            sock.sendto(reply, addr)


def bind(port):
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("0.0.0.0", port))
    srv.listen(16)
    return srv


def serve_forever(srv, handler, *args):
    while True:
        conn, _ = srv.accept()
        threading.Thread(target=handler, args=(conn, *args), daemon=True).start()


if __name__ == "__main__":
    udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    udp.bind(("0.0.0.0", int(os.environ.get("SNMP_PORT", "161"))))
    ftp = bind(int(os.environ.get("FTP_PORT", "21")))
    ssh = bind(int(os.environ.get("SSH_PORT", "22")))
    key = paramiko.RSAKey.generate(2048)
    threading.Thread(target=snmp_serve, args=(udp,), daemon=True).start()
    threading.Thread(target=serve_forever, args=(ftp, ftp_handle), daemon=True).start()
    serve_forever(ssh, ssh_handle, key)
