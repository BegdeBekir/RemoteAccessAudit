import argparse
import socket
import struct

import fake_remote as fr

from remoteaccessaudit import _core as core
from remoteaccessaudit import cli


def args(**kw):
    a = argparse.Namespace(timeout=3.0, connect_timeout=2.0, protocol=None, no_confirm=False, no_exposure_finding=False)
    a.__dict__.update(kw)
    return a


def serve(handler):
    s = fr.serve(0, handler, "127.0.0.1")
    return s, s.getsockname()[1]


def run(handler, proto, **kw):
    s, port = serve(handler)
    try:
        return cli.audit(core.Target("127.0.0.1", port), args(protocol=proto, **kw))
    finally:
        s.close()


def checks(res):
    return {f.check: f for f in res[1]}


def test_vnc_no_auth_confirmed():
    res = run(fr.vnc(), "vnc")
    c = checks(res)
    assert c["vnc-no-auth"].severity == "critical" and "legacy:1 (root)" in c["vnc-no-auth"].detail
    assert res[0][0]["detail"] == "desktop 'legacy:1 (root)' 1024x768"


def test_vnc_no_auth_without_confirmation():
    res = run(fr.vnc(), "vnc", no_confirm=True)
    c = checks(res)
    assert "confirmed" not in c["vnc-no-auth"].detail and res[0][0]["detail"] == ""


def test_vnc_37_none():
    res = run(fr.vnc(version=b"RFB 003.007\n"), "vnc")
    assert checks(res)["vnc-no-auth"].evidence["no_auth_confirmed"]


def test_vnc_password_and_rfb33():
    c = checks(run(fr.vnc(types=(2, 16)), "vnc"))
    assert c["vnc-password-auth"].severity == "medium" and "vnc-no-auth" not in c
    res = run(fr.vnc(version=b"RFB 003.003\n", types=(2,)), "vnc")
    assert res[0][0]["service"] == "VNC (RFB 3.3)" and "vnc-password-auth" in checks(res)


def test_vencrypt_subtypes():
    res = run(fr.vnc(types=(19,), vencrypt=(260, 256, 262)), "vnc")
    c = checks(res)
    assert "X509None" in c["vnc-no-auth"].detail and c["vnc-plain-auth"].severity == "high"
    assert res[0][0]["auth"] == "VeNCrypt (X509None/Plain/X509Plain)"
    c = checks(run(fr.vnc(types=(19,), vencrypt=(262, 259)), "vnc"))
    assert set(c) == {"vnc-exposed"}


def test_vnc_refusal_reason():
    def h(c):
        c.sendall(b"RFB 003.008\n")
        c.recv(12)
        msg = b"Too many security failures"
        c.sendall(b"\x00" + struct.pack(">I", len(msg)) + msg)
    res = run(h, "vnc")
    assert res[0][0]["auth"] == "Too many security failures" and set(checks(res)) == {"vnc-exposed"}


def test_not_vnc():
    def h(c):
        c.sendall(b"SSH-2.0-OpenSSH_9.6\r\n")
    assert run(h, "vnc") is None


def test_x11_open():
    res = run(fr.x11, "x11")
    c = checks(res)
    assert c["x11-open"].evidence["vendor"] == "The X.Org Foundation" and c["x11-open"].evidence["release"] == 12101004


def test_x11_refused():
    def h(c):
        c.recv(12)
        reason = b"No protocol specified\n"
        pad = b"\x00" * (-len(reason) % 4)
        c.sendall(struct.pack("<BBHHH", 0, len(reason), 11, 0, (len(reason) + len(pad)) // 4) + reason + pad)
    res = run(h, "x11")
    c = checks(res)
    assert c["x11-listening"].severity == "low" and res[0][0]["detail"] == "No protocol specified"
    assert run(h, "x11", no_exposure_finding=True)[1] == []


def test_tools():
    for handler, real, check in ((fr.radmin, 4899, "remote-tool-radmin"), (fr.ica, 1494, "remote-tool-citrix-ica")):
        s, port = serve(handler)
        cli.PORT_ALIAS[port] = real
        try:
            res = cli.audit(core.Target("127.0.0.1", port), args(protocol="tool"))
            assert checks(res)[check].evidence["confirmed"] and res[0][0]["detail"] == "confirmed by protocol"
        finally:
            del cli.PORT_ALIAS[port]
            s.close()


def test_port_only_tool_is_lowered():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    s.listen(1)
    port = s.getsockname()[1]
    cli.PORT_ALIAS[port] = 5631
    try:
        res = cli.audit(core.Target("127.0.0.1", port), args(protocol="tool"))
        f = res[1][0]
        assert f.check == "remote-tool-pcanywhere" and f.severity == "low" and "port number only" in f.detail
    finally:
        del cli.PORT_ALIAS[port]
        s.close()


def test_kind_for():
    a = args()
    assert cli.kind_for(5901, a) == "vnc" and cli.kind_for(6002, a) == "x11" and cli.kind_for(4899, a) == "tool"
    assert cli.kind_for(6002, args(protocol="vnc")) == "vnc"


def test_closed():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    assert cli.audit(core.Target("127.0.0.1", port), args(protocol="vnc")) is None


def test_parser():
    a = cli.parser().parse_args(["10.0.0.1", "-p", "5900-5902"])
    assert a.ports == [5900, 5901, 5902] and not a.no_confirm


# --- final pass: Tight sub-types, SPICE, RFB server hints, TeamViewer / AnyDesk confirmation ---------------------------

def test_tight_noauth_and_vncauth():
    c = checks(run(fr.vnc(types=(16,), tight_none=True), "vnc"))
    assert "vnc-no-auth" in c and "Tight" in c["vnc-no-auth"].detail and "vnc-password-auth" in c
    res = run(fr.vnc(types=(16,)), "vnc")
    assert "Tight (VNCAUTH)" in res[0][0]["auth"] and "vnc-no-auth" not in checks(res)


def test_rfb_server_hint():
    res = run(fr.vnc(version=b"RFB 003.889\n", types=(2,)), "vnc")
    assert "Apple" in res[0][0]["service"]


def test_spice_plain_and_tls_only():
    res = run(fr.spice(), "vnc", timeout=1.0)
    assert res[0][0]["service"] == "SPICE 2.2" and res[0][0]["auth"] == "spice ticket, SASL" and "spice-plain" in checks(res)
    res = run(fr.spice(error=5), "vnc", timeout=1.0)
    assert res[0][0]["detail"] == "TLS port required" and res[1] == []


def test_teamviewer_confirmed(monkeypatch):
    def tv(c):
        if c.recv(16).startswith(bytes([0x17, 0x24])):
            c.sendall(bytes([0x17, 0x24, 0x11, 0x04, 0, 0, 0, 0, 0]))
    s, port = serve(tv)
    monkeypatch.setitem(cli.PORT_ALIAS, port, 5938)
    try:
        res = cli.audit(core.Target("127.0.0.1", port), args(protocol="tool"))
        assert res[0][0]["service"] == "TeamViewer" and res[0][0]["detail"] == "confirmed by protocol"
    finally:
        s.close()
