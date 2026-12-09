"""Lab / test stub: remote-access services. VNC without authentication (5900, desktop name), VNC with password auth
(5901), VeNCrypt with TLSNone / Plain (5902), RFB 3.3 with VNC auth (5903), an X11 server that accepts unauthenticated
clients (6000), Citrix ICA (1494) and Radmin (4899). Nothing behind them: no framebuffer, no shell."""
import socket
import struct
import threading


def spice(error=0, caps=0b0111):
    """SPICE server: waits for the client's REDQ link message, answers a SpiceLinkReply."""
    def h(c):
        hdr = c.recv(16)
        if hdr[:4] != b"REDQ":
            return
        c.recv(struct.unpack("<I", hdr[12:16])[0])
        body = struct.pack("<I", error) + bytes(162) + struct.pack("<III", 1, 0, 178) + struct.pack("<I", caps)
        c.sendall(b"REDQ" + struct.pack("<III", 2, 2, len(body)) + body)
    return h


def vnc(version=b"RFB 003.008\n", types=(1,), name=b"legacy:1 (root)", vencrypt=(257, 256), tight_none=False):
    def h(c):
        c.sendall(version)
        cv = c.recv(12)
        if version.startswith(b"RFB 003.003") or cv.startswith(b"RFB 003.003"):
            c.sendall(struct.pack(">I", types[0]))
            if types[0] == 2:
                c.sendall(b"\x00" * 16)
            return
        c.sendall(bytes([len(types)]) + bytes(types))
        sel = c.recv(1)
        if not sel:
            return
        t = sel[0]
        if t == 1:
            if not version.startswith(b"RFB 003.007"):
                c.sendall(struct.pack(">I", 0))
            c.recv(1)  # ClientInit
            c.sendall(struct.pack(">HH", 1024, 768) + bytes(16) + struct.pack(">I", len(name)) + name)
            c.recv(10)
        elif t == 2:
            c.sendall(b"\x11" * 16)  # challenge; the client never answers it
            c.recv(16)
        elif t == 16:                                    # Tight: one tunnel (NOTUNNEL), then auth capabilities
            c.sendall(struct.pack(">I", 1) + struct.pack(">I", 0) + b"TGHTNOTUNNEL")
            c.recv(4)
            caps = [(1, b"STDVNOAUTH__"), (2, b"STDVVNCAUTH_")] if tight_none else [(2, b"STDVVNCAUTH_")]
            c.sendall(struct.pack(">I", len(caps)) + b"".join(struct.pack(">I", code) + sig for code, sig in caps))
            c.recv(4)
        elif t == 19:
            c.sendall(b"\x00\x02")
            c.recv(2)
            c.sendall(b"\x00" + bytes([len(vencrypt)]) + b"".join(struct.pack(">I", s) for s in vencrypt))
            c.recv(4)
    return h


def x11(c):
    req = c.recv(12)
    vendor = b"The X.Org Foundation"
    body = struct.pack("<IIIIHHBBBBBBBB4x", 12101004, 0x400000, 0x3FFFFF, 256, len(vendor), 65535, 0, 0, 0, 0, 32, 32, 8, 255) + vendor
    body += b"\x00" * (-len(body) % 4)
    if req[:1] == b"l":
        c.sendall(struct.pack("<BBHHH", 1, 0, 11, 0, len(body) // 4) + body)
    c.recv(16)


def ica(c):
    for _ in range(3):
        c.sendall(b"\x7f\x7fICA\x00")
    c.recv(16)


def radmin(c):
    if c.recv(16).startswith(b"\x01\x00\x00\x00\x01"):
        c.sendall(b"\x01\x00\x00\x00\x25\x00\x00\x00\x01\x00\x00\x00" + bytes(29))


SERVICES = {5900: vnc(), 5901: vnc(types=(2,)), 5902: vnc(types=(19,)), 5903: vnc(version=b"RFB 003.003\n", types=(2,)),
            5904: vnc(types=(16,), tight_none=True), 5905: spice(), 6000: x11, 1494: ica, 4899: radmin}


def serve(port, handler, bind="0.0.0.0"):
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((bind, port))
    s.listen(16)

    def loop():
        while True:
            try:
                c, _ = s.accept()
            except OSError:
                return
            c.settimeout(5)

            def run(c=c):
                try:
                    handler(c)
                except OSError:
                    pass
                finally:
                    c.close()
            threading.Thread(target=run, daemon=True).start()
    threading.Thread(target=loop, daemon=True).start()
    return s


if __name__ == "__main__":
    for p, h in SERVICES.items():
        serve(p, h)
    threading.Event().wait()
