"""RemoteAccessAudit — remote-control services: VNC (security types offered, VeNCrypt sub-types, servers that need no
password — confirmed up to the desktop name), open X11 displays (connection setup accepted without a cookie), and
third-party remote-administration tools (Citrix ICA, Radmin, TeamViewer, AnyDesk, pcAnywhere, DameWare, NoMachine,
Splashtop). Read-only: no password is tried, and an unauthenticated VNC session is opened as 'shared' and closed right
after ServerInit — no framebuffer, keyboard or mouse message is ever sent."""
from __future__ import annotations

import functools
import re
import socket
import struct

from . import __version__
from . import _core as core

VNC_PORTS = list(range(5900, 5911)) + [5800]
X11_PORTS = list(range(6000, 6006))
TOOLS = {  # port: (name, severity, why)
    1494: ("Citrix ICA", "info", "Citrix Virtual Apps / XenApp ICA listener"),
    2598: ("Citrix CGP (session reliability)", "info", "Citrix session reliability listener"),
    4899: ("Radmin", "low", "Radmin remote control (third-party admin tool, own accounts / passwords)"),
    5938: ("TeamViewer", "low", "TeamViewer listening for direct LAN connections"),
    7070: ("AnyDesk", "low", "AnyDesk direct connection listener"),
    5631: ("pcAnywhere", "medium", "Symantec pcAnywhere — discontinued, unpatched RCE (CVE-2011-3478) and source-code leak"),
    6129: ("DameWare Mini Remote Control", "medium", "DameWare MRC — unauthenticated RCE in older versions (CVE-2019-3980, CVE-2024-28986 class)"),
    4000: ("NoMachine", "low", "NoMachine NX remote desktop"),
    6783: ("Splashtop", "low", "Splashtop Streamer"),
}
SEC_TYPES = {0: "invalid", 1: "None", 2: "VNC authentication", 5: "RA2", 6: "RA2ne", 16: "Tight", 17: "Ultra", 18: "TLS", 19: "VeNCrypt",
             20: "SASL", 21: "MD5 hash", 22: "xvp", 30: "Apple Remote Desktop", 35: "Apple (macOS)", 113: "MSLogon II",
             129: "Unix login (TigerVNC)"}
VENCRYPT = {0: "None", 1: "None", 2: "VNC", 256: "Plain", 257: "TLSNone", 258: "TLSVnc", 259: "TLSPlain", 260: "X509None", 261: "X509Vnc",
            262: "X509Plain", 263: "TLSSASL", 264: "X509SASL"}
NO_AUTH_SUBTYPES = {0, 1, 257, 260}
PLAIN_SUBTYPES = {256}
CONNECT_TIMEOUT = [1.5]
PORT_ALIAS: dict = {}  # non-standard port -> the standard tool port whose probe applies


def connect(host, port, timeout):
    s = socket.create_connection((host, port), timeout=min(timeout, CONNECT_TIMEOUT[0]))
    s.settimeout(timeout)
    return s


def recv_exact(s, n):
    b = b""
    while len(b) < n:
        c = s.recv(n - len(b))
        if not c:
            raise OSError("closed")
        b += c
    return b


# --- VNC ----------------------------------------------------------------------------------------------------------------

def vnc_probe(host, port, timeout, confirm=True):
    """{'version', 'types', 'vencrypt', 'no_auth_confirmed', 'desktop', 'error'} or None when not RFB."""
    s = connect(host, port, timeout)
    try:
        hello = recv_exact(s, 12)
        m = re.match(rb"RFB (\d{3})\.(\d{3})\n", hello)
        if not m:
            return None
        major, minor = int(m.group(1)), int(m.group(2))
        info = {"version": "%d.%d" % (major, minor), "types": [], "vencrypt": [], "no_auth_confirmed": False, "desktop": "", "error": ""}
        if (major, minor) < (3, 7) or minor in (5,):
            s.sendall(b"RFB 003.003\n")
            t = struct.unpack(">I", recv_exact(s, 4))[0]
            if t == 0:
                n = struct.unpack(">I", recv_exact(s, 4))[0]
                info["error"] = recv_exact(s, min(n, 512)).decode("latin-1")
                return info
            info["types"] = [t]
            if t == 1 and confirm:
                _client_init(s, info)
            return info
        reply = b"RFB 003.008\n" if (major, minor) >= (3, 8) else b"RFB 003.007\n"
        s.sendall(reply)
        n = recv_exact(s, 1)[0]
        if n == 0:
            ln = struct.unpack(">I", recv_exact(s, 4))[0]
            info["error"] = recv_exact(s, min(ln, 512)).decode("latin-1")
            return info
        info["types"] = list(recv_exact(s, n))
        if 1 in info["types"] and confirm:
            s.sendall(b"\x01")
            if reply == b"RFB 003.008\n":
                res = struct.unpack(">I", recv_exact(s, 4))[0]
                if res != 0:
                    info["error"] = "SecurityResult %d" % res
                    return info
            _client_init(s, info)
        elif 19 in info["types"]:
            s.sendall(b"\x13")
            ver = recv_exact(s, 2)
            s.sendall(b"\x00\x02" if ver >= b"\x00\x02" else ver)
            if recv_exact(s, 1) != b"\x00":
                return info
            cnt = recv_exact(s, 1)[0]
            info["vencrypt"] = [struct.unpack(">I", recv_exact(s, 4))[0] for _ in range(cnt)]
        return info
    finally:
        s.close()


def _client_init(s, info):
    s.sendall(b"\x01")  # ClientInit, shared: do not disconnect other viewers
    w, h = struct.unpack(">HH", recv_exact(s, 4))
    recv_exact(s, 16)  # pixel format
    n = struct.unpack(">I", recv_exact(s, 4))[0]
    info["desktop"] = recv_exact(s, min(n, 256)).decode("utf-8", "replace")
    info["geometry"] = "%dx%d" % (w, h)
    info["no_auth_confirmed"] = True


# --- X11 ----------------------------------------------------------------------------------------------------------------

def x11_probe(host, port, timeout):
    """Connection setup without authorization data. {'status': 'open'|'refused'|'authenticate', 'reason', 'vendor', 'release'}"""
    s = connect(host, port, timeout)
    try:
        s.sendall(struct.pack("<cxHHHH2x", b"l", 11, 0, 0, 0))
        head = recv_exact(s, 8)
        status = head[0]
        if status not in (0, 1, 2):
            return None
        extra = struct.unpack("<H", head[6:8])[0] * 4
        body = recv_exact(s, min(extra, 65536)) if extra else b""
        if status == 0:
            return {"status": "refused", "reason": body[:head[1]].decode("latin-1", "replace").strip(), "vendor": "", "release": 0}
        if status == 2:
            return {"status": "authenticate", "reason": body.rstrip(b"\x00").decode("latin-1", "replace")[:200], "vendor": "", "release": 0}
        release = struct.unpack("<I", body[0:4])[0]
        vlen = struct.unpack("<H", body[16:18])[0]
        vendor = body[32:32 + vlen].decode("latin-1", "replace")
        return {"status": "open", "reason": "", "vendor": vendor, "release": release}
    finally:
        s.close()


# --- other tools --------------------------------------------------------------------------------------------------------

def tool_probe(host, port, timeout):
    """Port-based identification, confirmed by a banner / probe where the protocol allows it."""
    real = PORT_ALIAS.get(port, port)
    name, sev, why = TOOLS[real]
    s = connect(host, port, timeout)
    confirmed = False
    try:
        s.settimeout(min(timeout, 2.0))
        if real == 1494:
            try:
                confirmed = b"ICA" in s.recv(64)
            except socket.timeout:
                pass
        elif real == 4899:
            s.sendall(b"\x01\x00\x00\x00\x01\x00\x00\x00\x08\x08")
            try:
                confirmed = s.recv(16).startswith(b"\x01\x00\x00\x00\x25")
            except socket.timeout:
                pass
    except OSError:
        pass
    finally:
        s.close()
    return {"tool": name, "severity": sev, "why": why, "confirmed": confirmed}


def kind_for(port, args):
    if args.protocol:
        return args.protocol
    if port in X11_PORTS:
        return "x11"
    if port in TOOLS:
        return "tool"
    return "vnc"


def audit(target, args):
    host, port = target.host, target.port
    CONNECT_TIMEOUT[0] = args.connect_timeout
    hp = core.hostport(host, port)
    kind = kind_for(port, args)
    F = []

    def add(check, sev, title, detail, ev, fix):
        F.append(core.Finding(host, port, check, title, sev, detail, ev, fix))

    try:
        if kind == "vnc":
            info = vnc_probe(host, port, args.timeout, not args.no_confirm)
        elif kind == "x11":
            info = x11_probe(host, port, args.timeout)
        else:
            info = tool_probe(host, port, args.timeout)
    except (OSError, struct.error, IndexError) as e:
        core.debug("%s: %s" % (hp, e))
        return None
    if info is None:
        return None
    row = {"host": host, "port": port, "service": "", "auth": "", "detail": ""}
    if kind == "vnc":
        types = [SEC_TYPES.get(t, str(t)) for t in info["types"]]
        sub = [VENCRYPT.get(t, str(t)) for t in info["vencrypt"]]
        shown = [("VeNCrypt (%s)" % "/".join(sub)) if (t == "VeNCrypt" and sub) else t for t in types]
        row.update(service="VNC (RFB %s)" % info["version"], auth=", ".join(shown) or info["error"],
                   detail=("desktop '%s' %s" % (info["desktop"], info.get("geometry", ""))).strip() if info["no_auth_confirmed"] else "")
        ev = dict(info, types=types, vencrypt=sub)
        if 1 in info["types"] or (set(info["vencrypt"]) & NO_AUTH_SUBTYPES):
            confirmed = info["no_auth_confirmed"]
            add("vnc-no-auth", "critical", "VNC without authentication", "%s offers %s%s: anyone on the network can view and control "
                "the desktop." % (hp, "security type None" if 1 in info["types"] else "VeNCrypt " + "/".join(VENCRYPT[t] for t in set(info["vencrypt"]) & NO_AUTH_SUBTYPES),
                                  " — confirmed: ServerInit returned desktop '%s'" % info["desktop"] if confirmed else ""), ev,
                "Require a password (and preferably OS / TLS authentication); bind VNC to localhost and tunnel it over SSH.")
        if 2 in info["types"] or (set(info["vencrypt"]) & {2, 258, 261}):
            add("vnc-password-auth", "medium", "VNC password authentication (DES, 8 characters)", "%s uses classic VNC authentication: "
                "the password is truncated to 8 characters, there are no user names, and a captured challenge / response can be "
                "cracked offline.%s" % (hp, "" if 2 not in info["types"] else " Many servers also have no lockout."), ev,
                "Use VNC with OS-account / TLS authentication (VeNCrypt X509Plain, RealVNC system auth) or RDP / SSH instead.")
        if set(info["vencrypt"]) & PLAIN_SUBTYPES:
            add("vnc-plain-auth", "high", "VNC user / password sent in clear text (VeNCrypt Plain)", "%s offers VeNCrypt Plain: the "
                "operating-system user name and password cross the network unencrypted." % hp, ev,
                "Offer only the TLS / X509 variants (TLSPlain, X509Plain).")
        if not F and not args.no_exposure_finding:
            add("vnc-exposed", "info", "VNC server", "%s runs VNC (%s)." % (hp, row["auth"]), ev, "Limit VNC to management networks.")
    elif kind == "x11":
        row.update(service="X11 (display :%d)" % (port - 6000), auth=info["status"], detail=info["vendor"] or info["reason"][:60])
        if info["status"] == "open":
            add("x11-open", "critical", "X11 display open without authentication", "%s accepted an X11 connection without any "
                "authorization cookie (%s, release %d): keystrokes can be logged, screenshots taken and input injected on display "
                ":%d." % (hp, info["vendor"], info["release"], port - 6000), info,
                "Remove 'xhost +' / -ac, start X with -nolisten tcp, and use SSH X11 forwarding.")
        elif not args.no_exposure_finding:
            add("x11-listening", "low", "X11 listening on TCP", "%s accepts X11 connections on TCP (%s: %s); access control is "
                "enabled, but X over the network is unencrypted." % (hp, info["status"], info["reason"][:80] or "-"), info,
                "Start the X server with -nolisten tcp.")
    else:
        row.update(service=info["tool"], auth="", detail="confirmed by protocol" if info["confirmed"] else "port only")
        add("remote-tool-" + re.sub(r"[^a-z]+", "-", info["tool"].lower()).strip("-"), info["severity"] if info["confirmed"] or info["severity"] != "medium" else "low",
            "%s listening" % info["tool"], "%s: %s (%s)." % (hp, info["why"], "identified by its protocol" if info["confirmed"] else
                                                          "identified by port number only — confirm the service"), info,
            "Allow remote-administration tools only from management hosts, keep them updated, or remove them in favour of the "
            "standard (RDP / SSH) with central authentication.")
    return [row], F


async def run(args) -> int:
    ports = args.ports or (VNC_PORTS + X11_PORTS + sorted(TOOLS))
    targets = core.build_targets(args, services=("vnc", "vnc-http", "x11", "citrix-ica", "radmin", "teamviewer", "anydesk", "pcanywheredata",
                                                 "dameware", "nomachine"), ports=tuple(ports))
    targets = core.with_ports(targets, ports)
    report = core.Report("remoteaccessaudit", __version__, targets=len(targets))
    res = await core.run_all(targets, functools.partial(audit, args=args), args.concurrency, args.rate, not args.quiet, "services")
    for r in res:
        if r:
            report.results += r[0]
            report.findings += r[1]
    core.write_report(report, args, COLUMNS)
    return 0


COLUMNS = [("host", "HOST"), ("port", "PORT"), ("service", "SERVICE"), ("auth", "AUTHENTICATION"), ("detail", "DETAIL")]


def parser():
    p = core.base_parser("remoteaccessaudit", "Remote-control services: VNC without / with weak authentication, open X11 displays, "
                         "third-party remote-admin tools (Radmin, Citrix, TeamViewer, AnyDesk, pcAnywhere, DameWare, NoMachine). "
                         "No password is tried.", __version__,
                         epilog="examples:\n  remoteaccessaudit 10.0.0.0/24\n  remoteaccessaudit --from portprobe.json -o remote.json\n"
                                "  remoteaccessaudit 10.0.0.9:15900 --protocol vnc")
    g = p.add_argument_group("options")
    g.add_argument("-p", "--ports", type=core.parse_ports, help="ports for targets without one (default: VNC 5800, 5900-5910, X11 "
                   "6000-6005, and the tool ports)")
    g.add_argument("--protocol", choices=("vnc", "x11", "tool"), help="force the protocol for non-standard ports")
    g.add_argument("--no-confirm", action="store_true", help="do not open the unauthenticated VNC session to read the desktop name")
    g.add_argument("--no-exposure-finding", action="store_true", help="no info / low finding for protected VNC / X11")
    g.add_argument("--connect-timeout", type=float, default=1.5, help="TCP connect timeout (default 1.5)")
    p.set_defaults(timeout=4.0, concurrency=64)
    return p


def main(argv=None) -> int:
    return core.main_wrapper(run, parser(), argv)
