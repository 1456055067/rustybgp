#!/usr/bin/env python3
"""scalegen: BGP load generator, fast sink and timing helper for tests/scale.

Subcommands (each prints one JSON event per line on stdout):

* ``gen``: one iBGP sender. It builds all of its UPDATEs into a single
  buffer before it connects, then announces, withdraws or closes on stdin
  commands (``announce``, ``prepare-withdraw``, ``withdraw``, ``close``,
  ``status``).
* ``sink``: one iBGP route-reflector client. It counts the prefixes the DUT
  advertises in a bytearray indexed by the generator's prefix index and
  reports when all are present (``full``), all carry the expected
  LOCAL_PREF (``converged``), all are gone (``empty``) and when a
  ROUTE-REFRESH has been answered (``covered``). Stdin commands: ``refresh``,
  ``mark``, ``expect <local-pref>``, ``status``, ``close``.
* ``time``: run a command N times and report wall time and child CPU (used
  in the ctl container around the GoBGP CLI).
* ``poll``: run a command every interval and report per-peer accepted
  counts from ``gobgp neighbor -j`` output.
* ``selftest``: encode/parse round trips and hostile-input vectors.

Standard library only. "boot" in every event is CLOCK_BOOTTIME, which every
container on the same kernel shares, so events from different containers
are directly comparable.

Everything the DUT sends is parsed as hostile input: a length is checked
against the bytes that are actually there before it is used, an unknown
attribute is skipped by its length, and a malformed message is counted and
reported, never trusted or allowed to crash the sink.
"""

from __future__ import annotations

import argparse
import json
import os
import resource
import select
import socket
import struct
import subprocess
import sys
import threading
import time

MARKER = b"\xff" * 16
T_OPEN, T_UPDATE, T_NOTIFICATION, T_KEEPALIVE, T_ROUTE_REFRESH = 1, 2, 3, 4, 5

# Path attribute flags and type codes (RFC 4271 §4.3, RFC 4760, RFC 4360).
F_OPT, F_TRANS, F_PARTIAL, F_EXT = 0x80, 0x40, 0x20, 0x10
A_ORIGIN, A_AS_PATH, A_NEXT_HOP, A_LOCAL_PREF = 1, 2, 3, 5
A_MP_REACH, A_MP_UNREACH, A_EXT_COMMUNITIES = 14, 15, 16

AFI_IPV4, SAFI_UNICAST, SAFI_MPLS_VPN = 1, 1, 128

# RFC 4271 §4.1. Neither side advertises RFC 8654 extended messages.
MAX_MSG = 4096
HEADER = 19

ASN = 65000  # private (RFC 6996); generators and sinks are iBGP peers of the DUT

# LOCAL_PREF values the sink can tell apart: 100 .. 100+253. Generator i
# announces with 100 + i, so the best path is deterministic (RFC 4271 §9.1.2).
LP_BASE = 100
LP_SLOTS = 254
LP_OTHER = 255  # present, but no LOCAL_PREF or one outside the slots

_BOOT = getattr(time, "CLOCK_BOOTTIME", None)
_OUT = threading.Lock()


def boot() -> float:
    return time.clock_gettime(_BOOT) if _BOOT is not None else time.monotonic()


def cpu() -> float:
    t = os.times()
    return t.user + t.system


def emit(event: str, **kw) -> None:
    line = json.dumps({"event": event, "boot": round(boot(), 6), "cpu": round(cpu(), 3), **kw})
    with _OUT:
        sys.stdout.write(line + "\n")
        sys.stdout.flush()


class ParseError(Exception):
    pass


class FramingError(Exception):
    pass


# --------------------------------------------------------------------------
# Prefix layout shared by generator and sink
# --------------------------------------------------------------------------

class Layout:
    """Maps a prefix index to its NLRI and back.

    * v4: /plen prefixes (default host routes) from 10.0.0.0/8 (RFC 1918),
      index i -> 10.0.0.0 + (i << (32 - plen)). Up to 2^(plen-8) prefixes.
    * vpnv4: RD 65000:n (type 0, n = 1 + i // 10000), 10.0.0.0 + 256 * (i % 10000)
      /24, label 16 + (n - 1) (RFC 4364 §4.3.4).
    """

    # Label field of a VPN withdraw (see vpn_head).
    WITHDRAW_LABELS = ("announced", "compat")

    V4_BASE = 0x0A000000
    VPN_RD_ADMIN = ASN
    VPN_PER_RD = 10000
    VPN_BASE = 0x0A0000  # top three bytes of 10.0.0.0
    VPN_PREFIX_LEN = 24
    VPN_LABEL_BASE = 16
    VPN_MAX_RDS = 100000

    def __init__(self, family: str, space: int, v4_plen: int = 32):
        if family not in ("v4", "vpnv4"):
            raise ValueError(f"unknown family {family}")
        if space <= 0:
            raise ValueError("prefix space must be positive")
        self.family = family
        self.space = space
        if family == "v4":
            if not 9 <= v4_plen <= 32:
                raise ValueError("--v4-plen must be 9..32")
            cap = 1 << (v4_plen - 8)
            if space > cap:
                raise ValueError(f"{space} /{v4_plen} prefixes do not fit in 10.0.0.0/8 (max {cap})")
            self.plen = v4_plen
            self.shift = 32 - v4_plen
            self.nbytes = (v4_plen + 7) // 8
            self.afi, self.safi = AFI_IPV4, SAFI_UNICAST
        else:
            cap = self.VPN_PER_RD * self.VPN_MAX_RDS
            if space > cap:
                raise ValueError(f"at most {cap} VPNv4 prefixes")
            self.plen = 24 + 64 + self.VPN_PREFIX_LEN
            self.afi, self.safi = AFI_IPV4, SAFI_MPLS_VPN
        self._pfx3: list[bytes] | None = None

    # -- encode -----------------------------------------------------------

    def v4_nlri(self, i: int) -> bytes:
        addr = self.V4_BASE + (i << self.shift)
        return bytes([self.plen]) + addr.to_bytes(4, "big")[: self.nbytes]

    def vpn_head(self, rd_n: int, compat_label: bool = False) -> bytes:
        """Length, label and RD of one VPN NLRI (one label: no RFC 8277
        Multiple Labels capability is negotiated).

        RFC 8277 §2.4: in an MP_UNREACH_NLRI the label field is a
        Compatibility field that the sender SHOULD set to 0x800000 and the
        receiver MUST ignore. ``compat_label`` sends exactly that. Otherwise
        the field repeats the announced label, which a receiver must equally
        ignore; rustybgpd needs it because it rejects 0x800000 (a known gap,
        see README "VPNv4 withdraws").
        """
        label = b"\x80\x00\x00" if compat_label else \
            (((self.VPN_LABEL_BASE + rd_n - 1) << 4) | 1).to_bytes(3, "big")
        return bytes([self.plen]) + label + struct.pack("!HHI", 0, self.VPN_RD_ADMIN, rd_n)

    def vpn_prefixes(self) -> list[bytes]:
        if self._pfx3 is None:
            self._pfx3 = [(self.VPN_BASE + j).to_bytes(3, "big") for j in range(self.VPN_PER_RD)]
        return self._pfx3

    def vpn_nlri(self, i: int, compat_label: bool = False) -> bytes:
        rd_n, j = divmod(i, self.VPN_PER_RD)
        return self.vpn_head(rd_n + 1, compat_label) + self.vpn_prefixes()[j]

    # -- decode (all inputs come from the DUT) ----------------------------

    def v4_index(self, plen: int, addr: int) -> int:
        if plen != self.plen:
            return -1
        off = addr - self.V4_BASE
        if off < 0 or off & ((1 << self.shift) - 1):
            return -1
        idx = off >> self.shift
        return idx if idx < self.space else -1

    def vpn_index(self, rd: bytes, pbits: int, pfx: bytes) -> int:
        if pbits != self.VPN_PREFIX_LEN or len(rd) != 8 or len(pfx) != 3:
            return -1
        rd_type, admin, n = struct.unpack("!HHI", rd)
        if rd_type != 0 or admin != self.VPN_RD_ADMIN or n < 1:
            return -1
        j = int.from_bytes(pfx, "big") - self.VPN_BASE
        if j < 0 or j >= self.VPN_PER_RD:
            return -1
        idx = (n - 1) * self.VPN_PER_RD + j
        return idx if idx < self.space else -1


# --------------------------------------------------------------------------
# Encoding
# --------------------------------------------------------------------------

def msg(mtype: int, body: bytes) -> bytes:
    return MARKER + struct.pack("!HB", HEADER + len(body), mtype) + body


def attr(flags: int, code: int, value: bytes) -> bytes:
    if len(value) > 255 or flags & F_EXT:
        return struct.pack("!BBH", flags | F_EXT, code, len(value)) + value
    return struct.pack("!BBB", flags, code, len(value)) + value


def ip4(s: str) -> bytes:
    return socket.inet_aton(s)


def open_msg(my_as: int, hold: int, bgp_id: str, afi: int, safi: int) -> bytes:
    caps = (
        struct.pack("!BBHBB", 1, 4, afi, 0, safi)  # multiprotocol (RFC 4760)
        + struct.pack("!BB", 2, 0)  # route refresh (RFC 2918)
        + struct.pack("!BBI", 65, 4, my_as)  # 4-octet AS (RFC 6793)
    )
    opt = struct.pack("!BB", 2, len(caps)) + caps
    body = struct.pack("!BHH4sB", 4, my_as if my_as < 65536 else 23456, hold, ip4(bgp_id), len(opt)) + opt
    return msg(T_OPEN, body)


def route_refresh(afi: int, safi: int) -> bytes:
    return msg(T_ROUTE_REFRESH, struct.pack("!HBB", afi, 0, safi))


KEEPALIVE = msg(T_KEEPALIVE, b"")


class Encoder:
    """Builds one sender's UPDATEs straight into a bytearray (no per-prefix str)."""

    def __init__(self, lay: Layout, nexthop: str, local_pref: int, per_update: int = 0,
                 withdraw_label: str = "announced"):
        if withdraw_label not in Layout.WITHDRAW_LABELS:
            raise ValueError(f"withdraw label must be one of {Layout.WITHDRAW_LABELS}")
        self.lay = lay
        self.nh = ip4(nexthop)
        self.lp = local_pref
        self.per_update = per_update
        # VPN withdraws only; see Layout.vpn_head.
        self.compat_wd = withdraw_label == "compat"

    def _common(self) -> bytes:
        a = attr(F_TRANS, A_ORIGIN, b"\x00") + attr(F_TRANS, A_AS_PATH, b"") \
            + attr(F_TRANS, A_LOCAL_PREF, struct.pack("!I", self.lp))
        if self.lay.family == "v4":
            return a + attr(F_TRANS, A_NEXT_HOP, self.nh)
        # One route target, 65000:1 (RFC 4360 §4, two-octet AS specific).
        rt = struct.pack("!BBHI", 0x00, 0x02, ASN, 1)
        return a + attr(F_OPT | F_TRANS, A_EXT_COMMUNITIES, rt)

    def _per(self, room: int, item: int) -> int:
        per = room // item
        if self.per_update > 0:
            per = min(per, self.per_update)
        if per < 1:
            raise ValueError("no room for a prefix in an UPDATE")
        return per

    @staticmethod
    def _append(out: bytearray, body_parts: tuple) -> None:
        n = HEADER + sum(len(p) for p in body_parts)
        out += MARKER
        out += struct.pack("!HB", n, T_UPDATE)
        for p in body_parts:
            out += p

    def build(self, start: int, count: int, withdraw: bool) -> tuple[bytearray, int]:
        """All UPDATEs for prefixes [start, start+count). Returns (buffer, updates)."""
        if start < 0 or count <= 0 or start + count > self.lay.space:
            raise ValueError("prefix range outside the layout")
        out = bytearray()
        n_upd = 0
        end = start + count
        lay = self.lay
        if lay.family == "v4":
            item = 1 + lay.nbytes
            S = struct.Struct("!BI")
            base, shift, plen, nb = lay.V4_BASE, lay.shift, lay.plen, lay.nbytes
            if withdraw:
                per = self._per(MAX_MSG - HEADER - 4, item)
            else:
                attrs = self._common()
                per = self._per(MAX_MSG - HEADER - 4 - len(attrs), item)
                ahdr = struct.pack("!HH", 0, len(attrs)) + attrs
            for a in range(start, end, per):
                b = min(a + per, end)
                if nb == 4:
                    nl = b"".join([S.pack(plen, base + (i << shift)) for i in range(a, b)])
                else:
                    nl = b"".join([S.pack(plen, base + (i << shift))[:item] for i in range(a, b)])
                if withdraw:
                    self._append(out, (struct.pack("!H", len(nl)), nl, b"\x00\x00"))
                else:
                    self._append(out, (ahdr, nl))
                n_upd += 1
            return out, n_upd
        # VPNv4: everything in MP_REACH / MP_UNREACH (RFC 4760), always with
        # the extended-length flag so the attribute header is 4 bytes.
        item = 1 + 3 + 8 + 3
        pfx = lay.vpn_prefixes()
        per_rd = lay.VPN_PER_RD
        if withdraw:
            per = self._per(MAX_MSG - HEADER - 4 - 4 - 3, item)
            mp_hdr = struct.pack("!HB", lay.afi, lay.safi)
        else:
            common = self._common()
            per = self._per(MAX_MSG - HEADER - 4 - len(common) - 4 - 17, item)
            # 12-byte next hop: zero RD + IPv4 (RFC 4364 §4.3.4).
            mp_hdr = struct.pack("!HBB", lay.afi, lay.safi, 12) + b"\x00" * 8 + self.nh + b"\x00"
        for a in range(start, end, per):
            b = min(a + per, end)
            parts = []
            i = a
            while i < b:
                rd_i, j0 = divmod(i, per_rd)
                seg_end = min(b, (rd_i + 1) * per_rd)
                head = lay.vpn_head(rd_i + 1, withdraw and self.compat_wd)
                parts.append(b"".join([head + pfx[j] for j in range(j0, j0 + seg_end - i)]))
                i = seg_end
            nl = b"".join(parts)
            val = mp_hdr + nl
            if withdraw:
                pa = struct.pack("!BBH", F_OPT | F_EXT, A_MP_UNREACH, len(val)) + val
                self._append(out, (struct.pack("!HH", 0, len(pa)), pa))
            else:
                pa = common + struct.pack("!BBH", F_OPT | F_EXT, A_MP_REACH, len(val)) + val
                self._append(out, (struct.pack("!HH", 0, len(pa)), pa))
            n_upd += 1
        return out, n_upd


# --------------------------------------------------------------------------
# Decoding (hostile input)
# --------------------------------------------------------------------------

class Framer:
    """Splits a TCP byte stream into BGP messages; never trusts a length."""

    def __init__(self, max_len: int = MAX_MSG):
        self.buf = bytearray()
        self.off = 0
        self.max_len = max_len

    def feed(self, data: bytes) -> None:
        if self.off:
            del self.buf[: self.off]
            self.off = 0
        self.buf += data

    def pop(self) -> tuple[int, bytes] | None:
        b, off = self.buf, self.off
        if len(b) - off < HEADER:
            return None
        if b[off: off + 16] != MARKER:
            raise FramingError("bad marker")
        length = (b[off + 16] << 8) | b[off + 17]
        if length < HEADER or length > self.max_len:
            raise FramingError(f"bad length {length}")
        if len(b) - off < length:
            return None
        mtype = b[off + 18]
        body = bytes(b[off + HEADER: off + length])
        self.off = off + length
        return mtype, body


def parse_open(body: bytes) -> dict:
    if len(body) < 10:
        raise ParseError("short OPEN")
    version, my_as, hold = body[0], (body[1] << 8) | body[2], (body[3] << 8) | body[4]
    bgp_id = socket.inet_ntoa(body[5:9])
    olen = body[9]
    if 10 + olen > len(body):
        raise ParseError("OPEN optional parameters overrun")
    caps = []
    p, end = 10, 10 + olen
    while p < end:
        if end - p < 2:
            raise ParseError("truncated optional parameter")
        ptype, plen = body[p], body[p + 1]
        p += 2
        if p + plen > end:
            raise ParseError("optional parameter overruns")
        if ptype == 2:
            q, qend = p, p + plen
            while q < qend:
                if qend - q < 2:
                    raise ParseError("truncated capability")
                code, clen = body[q], body[q + 1]
                q += 2
                if q + clen > qend:
                    raise ParseError("capability overruns")
                caps.append({"code": code, "value": body[q: q + clen].hex()})
                q += clen
        p += plen
    return {"version": version, "as": my_as, "hold": hold, "bgp_id": bgp_id, "caps": caps}


def _v4_nlri(b: bytes, p: int, end: int, lay: Layout, out: list, unknown: list) -> None:
    v4 = lay.family == "v4"
    while p < end:
        plen = b[p]
        p += 1
        if plen > 32:
            raise ParseError(f"IPv4 prefix length {plen}")
        nb = (plen + 7) >> 3
        if p + nb > end:
            raise ParseError("IPv4 NLRI overruns")
        addr = int.from_bytes(b[p: p + nb], "big") << (8 * (4 - nb))
        idx = lay.v4_index(plen, addr) if v4 else -1
        if idx < 0:
            unknown.append(f"{socket.inet_ntoa(addr.to_bytes(4, 'big'))}/{plen}")
        else:
            out.append(idx)
        p += nb


def _vpn_nlri(b: bytes, p: int, end: int, lay: Layout, out: list, unknown: list) -> None:
    vpn = lay.family == "vpnv4"
    while p < end:
        plen = b[p]
        p += 1
        # One label (3 bytes) + RD (8 bytes) + 0..32 prefix bits.
        if plen < 88 or plen > 120:
            raise ParseError(f"VPNv4 NLRI length {plen}")
        nb = (plen + 7) >> 3
        if p + nb > end:
            raise ParseError("VPNv4 NLRI overruns")
        pbits = plen - 88
        rd = b[p + 3: p + 11]
        pfx = b[p + 11: p + nb]
        idx = lay.vpn_index(rd, pbits, pfx) if vpn else -1
        if idx < 0:
            unknown.append(f"{rd.hex()}:{pfx.hex()}/{pbits}")
        else:
            out.append(idx)
        p += nb


def parse_update(b: bytes, lay: Layout) -> dict:
    """Validate a whole UPDATE body and return what it announces and withdraws.

    Nothing is applied unless the whole message parses, so a malformed
    message never half-changes the sink's state.
    """
    n = len(b)
    if n < 4:
        raise ParseError("UPDATE shorter than 4 bytes")
    wlen = (b[0] << 8) | b[1]
    if 2 + wlen + 2 > n:
        raise ParseError("withdrawn routes length overruns")
    ann: list[int] = []
    wd: list[int] = []
    unknown: list[str] = []
    _v4_nlri(b, 2, 2 + wlen, lay, wd, unknown)
    p = 2 + wlen
    alen = (b[p] << 8) | b[p + 1]
    p += 2
    aend = p + alen
    if aend > n:
        raise ParseError("path attribute length overruns")
    lp = None
    reach = unreach = None
    nattrs = 0
    while p < aend:
        if aend - p < 3:
            raise ParseError("truncated attribute header")
        flags, code = b[p], b[p + 1]
        if flags & F_EXT:
            if aend - p < 4:
                raise ParseError("truncated extended attribute header")
            ln = (b[p + 2] << 8) | b[p + 3]
            p += 4
        else:
            ln = b[p + 2]
            p += 3
        if p + ln > aend:
            raise ParseError(f"attribute {code} overruns")
        if code == A_LOCAL_PREF:
            if ln != 4:
                raise ParseError(f"LOCAL_PREF length {ln}")
            lp = int.from_bytes(b[p: p + 4], "big")
        elif code == A_MP_REACH:
            if reach is not None:
                raise ParseError("duplicate MP_REACH_NLRI")
            reach = (p, p + ln)
        elif code == A_MP_UNREACH:
            if unreach is not None:
                raise ParseError("duplicate MP_UNREACH_NLRI")
            unreach = (p, p + ln)
        # Every other attribute, known or not, is skipped by its length.
        p += ln
        nattrs += 1
    _v4_nlri(b, aend, n, lay, ann, unknown)
    eor = wlen == 0 and alen == 0 and aend == n
    for rng, out, is_reach in ((reach, ann, True), (unreach, wd, False)):
        if rng is None:
            continue
        s, e = rng
        if e - s < 3:
            raise ParseError("short MP attribute")
        afi, safi = (b[s] << 8) | b[s + 1], b[s + 2]
        q = s + 3
        if is_reach:
            if e - q < 1:
                raise ParseError("MP_REACH_NLRI without next hop length")
            nhl = b[q]
            q += 1 + nhl + 1  # next hop, then one reserved byte (RFC 4760 §3)
            if q > e:
                raise ParseError("MP_REACH_NLRI next hop overruns")
        if (afi, safi) == (AFI_IPV4, SAFI_UNICAST):
            _v4_nlri(b, q, e, lay, out, unknown)
        elif (afi, safi) == (AFI_IPV4, SAFI_MPLS_VPN):
            _vpn_nlri(b, q, e, lay, out, unknown)
        else:
            unknown.append(f"afi {afi} safi {safi}")
        if not is_reach and q == e and wlen == 0 and nattrs == 1 and aend == n:
            eor = True  # RFC 4724 §2: an UPDATE with only an empty MP_UNREACH_NLRI
    return {"ann": ann, "wd": wd, "lp": lp, "unknown": unknown, "eor": eor}


class Tracker:
    """Per-prefix state of one sink: 1 byte per prefix, 0 = absent."""

    SAMPLE = 20

    def __init__(self, lay: Layout, expect_lp: int | None = None):
        self.lay = lay
        self.state = bytearray(lay.space)
        self.present = 0
        self.expect = 0
        self.conv = 0
        self.seen: bytearray | None = None
        self.seen_count = 0
        self.updates = self.ann = self.wd = self.eor = 0
        self.errors = 0
        self.error_samples: list[str] = []
        self.unknown = 0
        self.unknown_samples: list[str] = []
        self.lp_other = 0
        self.set_expect(expect_lp)

    @staticmethod
    def code(lp: int | None) -> int:
        if lp is None or not LP_BASE <= lp < LP_BASE + LP_SLOTS:
            return LP_OTHER
        return lp - LP_BASE + 1

    @property
    def converged(self) -> int:
        return self.conv if self.expect else self.present

    def set_expect(self, lp: int | None) -> None:
        self.expect = 0 if lp is None else self.code(lp)
        self.conv = self.state.count(self.expect) if self.expect else 0

    def mark(self) -> None:
        if self.seen is None:
            self.seen = bytearray(self.lay.space)
        else:
            self.seen[:] = bytes(self.lay.space)
        self.seen_count = 0

    def update(self, body: bytes) -> bool:
        self.updates += 1
        try:
            r = parse_update(body, self.lay)
        except (ParseError, IndexError, ValueError, struct.error) as e:
            self.errors += 1
            if len(self.error_samples) < self.SAMPLE:
                self.error_samples.append(f"{type(e).__name__}: {e}")
            return False
        if r["unknown"]:
            self.unknown += len(r["unknown"])
            room = self.SAMPLE - len(self.unknown_samples)
            if room > 0:
                self.unknown_samples.extend(r["unknown"][:room])
        if r["eor"]:
            self.eor += 1
        st = self.state
        ex = self.expect
        for idx in r["wd"]:
            old = st[idx]
            if old:
                self.present -= 1
                if old == ex:
                    self.conv -= 1
                st[idx] = 0
        self.wd += len(r["wd"])
        if r["ann"]:
            c = self.code(r["lp"])
            if c == LP_OTHER:
                self.lp_other += len(r["ann"])
            seen = self.seen
            for idx in r["ann"]:
                old = st[idx]
                if old == 0:
                    self.present += 1
                elif old == ex:
                    self.conv -= 1
                if c == ex:
                    self.conv += 1
                st[idx] = c
                if seen is not None and not seen[idx]:
                    seen[idx] = 1
                    self.seen_count += 1
            self.ann += len(r["ann"])
        return True

    def counters(self) -> dict:
        return {"present": self.present, "converged": self.converged, "seen": self.seen_count,
                "updates": self.updates, "nlri_ann": self.ann, "nlri_wd": self.wd, "eor": self.eor,
                "parse_errors": self.errors, "unknown_nlri": self.unknown, "lp_other": self.lp_other}


# --------------------------------------------------------------------------
# Sessions
# --------------------------------------------------------------------------

def connect(target: str, port: int, rcvbuf: int | None, timeout: float) -> socket.socket:
    deadline = time.monotonic() + timeout
    last: Exception | None = None
    while time.monotonic() < deadline:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            if rcvbuf:
                # Before connect: it fixes the window scale in the SYN.
                s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, rcvbuf)
            s.settimeout(5.0)
            s.connect((target, port))
            s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            return s
        except OSError as e:
            last = e
            s.close()
            time.sleep(0.5)
    raise ConnectionError(f"connect {target}:{port}: {last}")


def handshake(s: socket.socket, open_raw: bytes, timeout: float) -> tuple[dict, int, Framer]:
    """OPEN / KEEPALIVE exchange.

    Returns (DUT OPEN, negotiated hold time, framer). The framer may already
    hold UPDATEs: the DUT can start its initial dump in the same segment as
    its KEEPALIVE, so the caller keeps reading from it.
    """
    s.sendall(open_raw)
    fr = Framer()
    peer = None
    deadline = time.monotonic() + timeout
    my_hold = (open_raw[HEADER + 3] << 8) | open_raw[HEADER + 4]
    while time.monotonic() < deadline:
        s.settimeout(max(0.1, deadline - time.monotonic()))
        try:
            data = s.recv(65536)
        except socket.timeout:
            break
        if not data:
            raise ConnectionError("DUT closed the connection during the handshake")
        fr.feed(data)
        while (m := fr.pop()) is not None:
            mtype, body = m
            if mtype == T_OPEN:
                peer = parse_open(body)
                s.sendall(KEEPALIVE)
            elif mtype == T_KEEPALIVE and peer is not None:
                return peer, min(my_hold, peer["hold"]), fr
            elif mtype == T_NOTIFICATION:
                raise ConnectionError(f"NOTIFICATION {body[:2].hex()} during the handshake")
    raise ConnectionError("handshake timed out")


# --------------------------------------------------------------------------
# gen
# --------------------------------------------------------------------------

def cmd_gen(a: argparse.Namespace) -> int:
    lay = Layout(a.family, a.space, a.v4_plen)
    enc = Encoder(lay, a.nexthop, a.local_pref, a.per_update, a.withdraw_label)
    t0 = time.monotonic()
    ann, n_upd = enc.build(a.start, a.count, withdraw=False)
    emit("built", seconds=round(time.monotonic() - t0, 3), bytes=len(ann), updates=n_upd,
         prefixes=a.count, start=a.start, local_pref=a.local_pref)
    try:
        s = connect(a.target, a.port, None, a.connect_timeout)
        peer, hold, fr0 = handshake(s, open_msg(a.my_as, a.hold, a.bgp_id, lay.afi, lay.safi), 30.0)
    except (ConnectionError, ParseError, OSError) as e:
        emit("error", detail=str(e))
        return 2
    emit("established", hold=hold, peer_open=peer)
    s.settimeout(None)
    lock = threading.Lock()
    stop = threading.Event()
    rx = {"bytes": 0, "types": {}}

    def reader() -> None:
        # Drain whatever the DUT sends (it reflects routes to us only with
        # --senders-are-clients) so its writes to us never block.
        fr = Framer(max_len=65535)
        fr.feed(bytes(fr0.buf[fr0.off:]))
        while not stop.is_set():
            try:
                r, _, _ = select.select([s], [], [], 0.5)
                if not r:
                    continue
                data = s.recv(1 << 20)
            except (OSError, ValueError):
                return
            if not data:
                if not stop.is_set():
                    emit("session_down", detail="DUT closed the connection")
                return
            rx["bytes"] += len(data)
            fr.feed(data)
            try:
                while (m := fr.pop()) is not None:
                    rx["types"][m[0]] = rx["types"].get(m[0], 0) + 1
                    if m[0] == T_NOTIFICATION:
                        emit("notification", code=m[1][:1].hex(), subcode=m[1][1:2].hex(),
                             data=m[1][2:34].hex())
            except FramingError as e:
                emit("error", detail=f"framing: {e}")
                return

    def keepalives() -> None:
        while not stop.wait(max(1.0, hold / 3)):
            try:
                with lock:
                    s.sendall(KEEPALIVE)
            except OSError:
                return

    threading.Thread(target=reader, daemon=True).start()
    if hold:
        threading.Thread(target=keepalives, daemon=True).start()

    def blast(buf: bytearray) -> None:
        mv = memoryview(buf)
        step = 256 * 1024
        for off in range(0, len(mv), step):
            with lock:
                s.sendall(mv[off: off + step])
        mv.release()

    wd: bytearray | None = None
    rc = 0
    for line in sys.stdin:
        cmd = line.strip()
        try:
            if cmd == "announce":
                if ann is None:
                    emit("error", detail="announce buffer already released")
                    continue
                emit("announce_start", updates=n_upd)
                blast(ann)
                emit("announce_sent")
            elif cmd == "prepare-withdraw":
                ann = None  # the announce buffer is not needed again
                t1 = time.monotonic()
                wd, w_upd = enc.build(a.start, a.count, withdraw=True)
                emit("withdraw_ready", seconds=round(time.monotonic() - t1, 3), bytes=len(wd), updates=w_upd,
                     vpn_label=a.withdraw_label if lay.family == "vpnv4" else None)
            elif cmd == "withdraw":
                if wd is None:
                    emit("error", detail="withdraw before prepare-withdraw")
                    continue
                emit("withdraw_start")
                blast(wd)
                emit("withdraw_sent")
            elif cmd == "status":
                emit("status", rx_bytes=rx["bytes"])
            elif cmd == "close":
                break
            elif cmd:
                emit("error", detail=f"unknown command {cmd[:40]!r}")
        except OSError as e:
            emit("error", detail=f"send: {e}")
            rc = 3
            break
    emit("closing")
    stop.set()
    try:
        s.shutdown(socket.SHUT_RDWR)
    except OSError:
        pass
    s.close()
    emit("closed", rx_bytes=rx["bytes"], rx_types={str(k): v for k, v in rx["types"].items()})
    return rc


# --------------------------------------------------------------------------
# sink
# --------------------------------------------------------------------------

def cmd_sink(a: argparse.Namespace) -> int:
    lay = Layout(a.family, a.space, a.v4_plen)
    tr = Tracker(lay, a.expect_lp)
    try:
        s = connect(a.target, a.port, a.rcvbuf, a.connect_timeout)
        peer, hold, fr0 = handshake(s, open_msg(a.my_as, a.hold, a.bgp_id, lay.afi, lay.safi), 30.0)
    except (ConnectionError, ParseError, OSError) as e:
        emit("error", detail=str(e))
        return 2
    emit("established", hold=hold, peer_open=peer, **tr.counters())
    s.settimeout(5.0)
    fr = fr0
    target = lay.space
    stdin_fd = sys.stdin.fileno()
    stdin_open = True
    line_buf = b""
    rx_bytes = 0
    types: dict[int, int] = {}
    ka_every = hold / 3 if hold else None
    now = time.monotonic()
    next_ka = now + ka_every if ka_every else None
    next_prog = now + a.progress if a.progress > 0 else None
    # Token bucket for the slow-receiver variant.
    tokens = float(a.read_bps) if a.read_bps else None
    last_fill = now
    was_full = was_conv = False
    had_routes = False
    covered_armed = False
    rc = 0
    pending = fr.off < len(fr.buf)  # UPDATEs that arrived with the KEEPALIVE

    def edges() -> None:
        nonlocal was_full, was_conv, had_routes, covered_armed
        if tr.present == target and not was_full:
            emit("full", **tr.counters())
        was_full = tr.present == target
        c = tr.converged == target
        if c and not was_conv:
            emit("converged", **tr.counters())
        was_conv = c
        if tr.present:
            had_routes = True
        elif had_routes:
            had_routes = False
            emit("empty", **tr.counters())
        if covered_armed and tr.seen_count == target:
            covered_armed = False
            emit("covered", **tr.counters())

    while True:
        now = time.monotonic()
        waits = [1.0]
        if next_ka:
            waits.append(next_ka - now)
        if next_prog:
            waits.append(next_prog - now)
        if pending:
            waits.append(0.0)
        can_read = True
        if tokens is not None:
            tokens = min(float(a.read_bps), tokens + (now - last_fill) * a.read_bps)
            last_fill = now
            if tokens < 1024:
                can_read = False
                waits.append((1024 - tokens) / a.read_bps)
        rl = [s] if can_read else []
        if stdin_open:
            rl.append(stdin_fd)
        try:
            r, _, _ = select.select(rl, [], [], max(0.0, min(waits)))
        except (OSError, ValueError) as e:
            emit("error", detail=f"select: {e}")
            rc = 3
            break
        if s in r or pending:
            if s in r:
                n = 1 << 20 if tokens is None else max(1024, min(1 << 16, int(tokens)))
                try:
                    data = s.recv(n)
                except OSError as e:
                    emit("session_down", detail=str(e), **tr.counters())
                    rc = 3
                    break
                if not data:
                    emit("session_down", detail="DUT closed the connection", **tr.counters())
                    rc = 3
                    break
                rx_bytes += len(data)
                if tokens is not None:
                    tokens -= len(data)
                fr.feed(data)
            pending = False
            try:
                while (m := fr.pop()) is not None:
                    mtype, body = m
                    types[mtype] = types.get(mtype, 0) + 1
                    if mtype == T_UPDATE:
                        tr.update(body)
                    elif mtype == T_NOTIFICATION:
                        emit("notification", code=body[:1].hex(), subcode=body[1:2].hex(),
                             data=body[2:34].hex(), **tr.counters())
                        rc = 3
                        break
                    elif mtype == T_OPEN:
                        tr.errors += 1
                        tr.error_samples.append("OPEN after the session was up")
            except FramingError as e:
                emit("error", detail=f"framing: {e}", **tr.counters())
                rc = 3
                break
            if rc:
                break
            edges()
        if stdin_fd in r:
            chunk = os.read(stdin_fd, 4096)
            if not chunk:
                stdin_open = False
                break
            line_buf += chunk
            quit_ = False
            while b"\n" in line_buf:
                raw, line_buf = line_buf.split(b"\n", 1)
                cmd = raw.decode("ascii", "replace").strip().split()
                if not cmd:
                    continue
                if cmd[0] == "close":
                    quit_ = True
                    break
                if cmd[0] == "status":
                    emit("status", rx_bytes=rx_bytes, **tr.counters())
                elif cmd[0] == "mark":
                    tr.mark()
                    covered_armed = True
                    emit("marked", **tr.counters())
                elif cmd[0] == "refresh":
                    tr.mark()
                    covered_armed = True
                    try:
                        s.sendall(route_refresh(lay.afi, lay.safi))
                    except OSError as e:
                        emit("session_down", detail=str(e), **tr.counters())
                        rc, quit_ = 3, True
                        break
                    emit("refresh_sent", **tr.counters())
                elif cmd[0] == "expect" and len(cmd) == 2 and cmd[1].isdigit():
                    tr.set_expect(int(cmd[1]))
                    was_conv = False
                    emit("expect", local_pref=int(cmd[1]), **tr.counters())
                    edges()
                else:
                    emit("error", detail=f"unknown command {raw[:40]!r}")
            if quit_:
                break
        now = time.monotonic()
        if next_ka and now >= next_ka:
            try:
                s.sendall(KEEPALIVE)
            except OSError as e:
                emit("session_down", detail=str(e), **tr.counters())
                rc = 3
                break
            next_ka = now + ka_every
        if next_prog and now >= next_prog:
            emit("progress", rx_bytes=rx_bytes, **tr.counters())
            next_prog = now + a.progress
    try:
        s.close()
    except OSError:
        pass
    emit("closed", rx_bytes=rx_bytes, rx_types={str(k): v for k, v in types.items()},
         error_samples=tr.error_samples, unknown_samples=tr.unknown_samples, **tr.counters())
    return rc


# --------------------------------------------------------------------------
# time / poll (ctl container)
# --------------------------------------------------------------------------

def _children_cpu() -> tuple[float, int]:
    ru = resource.getrusage(resource.RUSAGE_CHILDREN)
    return ru.ru_utime + ru.ru_stime, ru.ru_maxrss


def _run_counted(cmd: list[str], head: int) -> dict:
    t0 = boot()
    c0, _ = _children_cpu()
    p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    out_head = bytearray()
    nbytes = 0
    nlines = 0
    err = bytearray()

    def drain_err() -> None:
        for chunk in iter(lambda: p.stderr.read(65536), b""):
            err.extend(chunk)
            if len(err) > 8192:
                del err[: len(err) - 8192]

    th = threading.Thread(target=drain_err, daemon=True)
    th.start()
    for chunk in iter(lambda: p.stdout.read(1 << 20), b""):
        nbytes += len(chunk)
        nlines += chunk.count(b"\n")
        if len(out_head) < head:
            out_head.extend(chunk[: head - len(out_head)])
    rc = p.wait()
    th.join(timeout=5)
    t1 = boot()
    c1, maxrss = _children_cpu()
    return {"rc": rc, "start": round(t0, 6), "end": round(t1, 6), "wall_s": round(t1 - t0, 6),
            "cpu_s": round(c1 - c0, 3), "children_maxrss_kb": maxrss, "stdout_bytes": nbytes,
            "stdout_lines": nlines, "stdout_head": out_head.decode("utf-8", "replace"),
            "stderr_tail": err.decode("utf-8", "replace")}


def cmd_time(a: argparse.Namespace) -> int:
    if not a.command:
        emit("error", detail="no command")
        return 2
    rc = 0
    for i in range(a.repeat):
        r = _run_counted(a.command, a.head)
        emit("timed", label=a.label, rep=i + 1, **r)
        rc = rc or r["rc"]
    return 0 if rc == 0 else 1


def peer_counts(j) -> dict[str, int]:
    """{neighbor address: sum of every "accepted" count} from `gobgp neighbor -j`.

    Tolerant of the exact JSON shape: it walks each peer object.
    """
    out: dict[str, int] = {}

    def walk(o, acc: dict) -> None:
        if isinstance(o, dict):
            for k, v in o.items():
                if k in ("neighbor_address", "neighborAddress") and isinstance(v, str) and "addr" not in acc:
                    acc["addr"] = v
                elif k == "accepted" and isinstance(v, int) and not isinstance(v, bool):
                    acc["accepted"] = acc.get("accepted", 0) + v
                else:
                    walk(v, acc)
        elif isinstance(o, list):
            for v in o:
                walk(v, acc)

    if isinstance(j, list):
        for peer in j:
            acc: dict = {}
            walk(peer, acc)
            if "addr" in acc:
                out[acc["addr"]] = acc.get("accepted", 0)
    return out


def cmd_poll(a: argparse.Namespace) -> int:
    peers = set(a.peers.split(",")) if a.peers else None
    reached = False
    stdin_fd = sys.stdin.fileno()
    while True:
        t0 = boot()
        try:
            p = subprocess.run(a.command, capture_output=True, timeout=30)
            j = json.loads(p.stdout or b"null")
        except (subprocess.TimeoutExpired, ValueError, OSError) as e:
            emit("poll_error", detail=str(e)[:200])
            j = None
        counts = peer_counts(j)
        total = sum(v for k, v in counts.items() if peers is None or k in peers)
        emit("poll", start=round(t0, 6), accepted=total, peers=counts)
        if a.want and total >= a.want and not reached:
            reached = True
            emit("reached", start=round(t0, 6), accepted=total)
        r, _, _ = select.select([stdin_fd], [], [], a.interval)
        if r:
            data = os.read(stdin_fd, 4096)
            if not data or b"stop" in data:
                break
    return 0


# --------------------------------------------------------------------------
# selftest
# --------------------------------------------------------------------------

def _frames(buf: bytes) -> list[tuple[int, bytes]]:
    fr = Framer()
    out = []
    # Feed in odd-sized pieces to exercise reassembly.
    for i in range(0, len(buf), 997):
        fr.feed(buf[i: i + 997])
        while (m := fr.pop()) is not None:
            out.append(m)
    if fr.off != len(fr.buf):
        raise AssertionError("trailing bytes after the last frame")
    return out


def _vpn_labels(body: bytes) -> set[int]:
    """Label fields of the MP_UNREACH NLRIs in one of our own withdraws
    (selftest only: the input is what Encoder built, not the DUT's)."""
    wl = int.from_bytes(body[0:2], "big")
    p = 2 + wl
    end = p + 2 + int.from_bytes(body[p: p + 2], "big")
    p += 2
    labels = set()
    while p < end:
        flags, code = body[p], body[p + 1]
        if flags & F_EXT:
            alen, p = int.from_bytes(body[p + 2: p + 4], "big"), p + 4
        else:
            alen, p = body[p + 2], p + 3
        if code == A_MP_UNREACH:
            q, qend = p + 3, p + alen
            while q < qend:
                nb = (body[q] + 7) >> 3
                labels.add(int.from_bytes(body[q + 1: q + 4], "big"))
                q += 1 + nb
        p += alen
    return labels


def cmd_selftest(_a: argparse.Namespace) -> int:
    checks = 0

    def ok(cond: bool, what: str) -> None:
        nonlocal checks
        if not cond:
            raise AssertionError(what)
        checks += 1

    for family, space, per in (("v4", 5000, 0), ("v4", 3001, 7), ("vpnv4", 25003, 0), ("vpnv4", 999, 50)):
        lay = Layout(family, space)
        tr = Tracker(lay, expect_lp=101)
        a_buf, a_n = Encoder(lay, "192.0.2.1", 100, per).build(0, space, withdraw=False)
        msgs = _frames(bytes(a_buf))
        ok(len(msgs) == a_n, f"{family}: frame count")
        ok(all(len(b) + HEADER <= MAX_MSG for _, b in msgs), f"{family}: every UPDATE fits 4096 B")
        if per:
            ok(len(msgs) == -(-space // per), f"{family}: --per-update {per} honoured")
        for _, body in msgs:
            ok(tr.update(body), f"{family}: valid UPDATE parses")
        ok(tr.present == space and tr.errors == 0 and tr.unknown == 0, f"{family}: all present")
        ok(tr.converged == 0, f"{family}: LP 100 is not the expected 101")
        # A second sender with a better LOCAL_PREF replaces every path.
        tr.mark()
        b_buf, _ = Encoder(lay, "192.0.2.2", 101, per).build(0, space, withdraw=False)
        for _, body in _frames(bytes(b_buf)):
            tr.update(body)
        ok(tr.converged == space and tr.present == space, f"{family}: converged on LP 101")
        ok(tr.seen_count == space, f"{family}: mark/seen covers every prefix")
        w_buf, _ = Encoder(lay, "192.0.2.1", 100, per).build(0, space, withdraw=True)
        for _, body in _frames(bytes(w_buf)):
            ok(tr.update(body), f"{family}: withdraw parses")
        ok(tr.present == 0 and tr.converged == 0, f"{family}: all withdrawn")
        # Index <-> NLRI round trip at the edges.
        for i in (0, 1, space // 2, space - 1):
            nl = lay.v4_nlri(i) if family == "v4" else lay.vpn_nlri(i)
            got: list[int] = []
            unk: list[str] = []
            (_v4_nlri if family == "v4" else _vpn_nlri)(nl, 0, len(nl), lay, got, unk)
            ok(got == [i] and not unk, f"{family}: index {i} round trip")

    # VPN withdraw label field (RFC 8277 §2.4): "announced" repeats the
    # announce label, "compat" sends 0x800000; the sink ignores the field,
    # so either form withdraws every prefix.
    lay = Layout("vpnv4", 20003)
    for form in Layout.WITHDRAW_LABELS:
        tr = Tracker(lay)
        for _, body in _frames(bytes(Encoder(lay, "192.0.2.1", 100).build(0, lay.space, withdraw=False)[0])):
            tr.update(body)
        w_buf, _ = Encoder(lay, "192.0.2.1", 100, withdraw_label=form).build(0, lay.space, withdraw=True)
        labels = set()
        for _, body in _frames(bytes(w_buf)):
            ok(tr.update(body), f"vpnv4 {form} withdraw parses")
            labels |= _vpn_labels(body)
        ok(tr.present == 0 and tr.errors == 0 and tr.unknown == 0, f"vpnv4 {form} withdraw empties the sink")
        if form == "compat":
            ok(labels == {0x800000}, f"compat withdraw label field is 0x800000: {labels}")
        else:
            want = {((Layout.VPN_LABEL_BASE + n) << 4) | 1 for n in range(3)}
            ok(labels == want, f"announced withdraw repeats the announce labels: {sorted(labels)}")
    try:
        Encoder(lay, "192.0.2.1", 100, withdraw_label="bogus")
        ok(False, "unknown withdraw label accepted")
    except ValueError:
        ok(True, "withdraw label checked")

    # Disjoint ranges (--disjoint): sender i encodes [i*n, (i+1)*n) of a
    # space of senders*n, one sink tracks them all. Start offsets of 9999
    # and 10001 cross a VPN RD boundary (10000 per RD).
    for family, n, senders, per in (("v4", 3001, 3, 0), ("v4", 1000, 4, 7), ("vpnv4", 9999, 3, 0),
                                    ("vpnv4", 10001, 2, 50), ("vpnv4", 4999, 5, 0)):
        space = n * senders
        lay = Layout(family, space)
        tr = Tracker(lay, expect_lp=100)
        for i in range(senders):
            buf, n_upd = Encoder(lay, f"192.0.2.{i + 1}", 100, per).build(i * n, n, withdraw=False)
            frames = _frames(bytes(buf))
            ok(len(frames) == n_upd, f"disjoint {family} sender {i}: frame count")
            for _, body in frames:
                ok(tr.update(body), f"disjoint {family} sender {i}: UPDATE parses")
            ok(tr.present == (i + 1) * n, f"disjoint {family} sender {i}: present {tr.present}")
            ok(all(tr.state[k] for k in range(i * n, (i + 1) * n)), f"disjoint {family} sender {i}: own range")
            ok(not any(tr.state[(i + 1) * n:]), f"disjoint {family} sender {i}: nothing beyond its range")
        ok(tr.converged == space and tr.errors == 0 and tr.unknown == 0, f"disjoint {family}: {tr.counters()}")
        # Withdraw the middle sender only.
        mid = senders // 2
        w, _ = Encoder(lay, "192.0.2.9", 100, per).build(mid * n, n, withdraw=True)
        for _, body in _frames(bytes(w)):
            ok(tr.update(body), f"disjoint {family}: middle withdraw parses")
        ok(tr.present == space - n and not any(tr.state[mid * n:(mid + 1) * n]),
           f"disjoint {family}: only the middle range withdrawn {tr.counters()}")
        # The edges of every range round-trip through the sink parser.
        for i in range(senders):
            for k in (i * n, i * n + n - 1):
                nl = lay.v4_nlri(k) if family == "v4" else lay.vpn_nlri(k)
                got: list[int] = []
                unk: list[str] = []
                (_v4_nlri if family == "v4" else _vpn_nlri)(nl, 0, len(nl), lay, got, unk)
                ok(got == [k] and not unk, f"disjoint {family}: edge {k} round trip")
    try:
        Encoder(Layout("vpnv4", 20000), "192.0.2.1", 100).build(10001, 10000, withdraw=False)
        ok(False, "disjoint range past the space accepted")
    except ValueError:
        ok(True, "disjoint range bound")

    # Hostile input: every truncation of a valid UPDATE is rejected or
    # parsed without an exception, and never half-applied.
    lay = Layout("vpnv4", 1000)
    one, _ = Encoder(lay, "192.0.2.1", 100, 3).build(0, 3, withdraw=False)
    body = _frames(bytes(one))[0][1]
    for cut in range(len(body)):
        tr = Tracker(lay)
        tr.update(body[:cut])
        ok(tr.present == 0, f"truncated VPN UPDATE at {cut} applies nothing")
    lay4 = Layout("v4", 1000)
    one4, _ = Encoder(lay4, "192.0.2.1", 100, 3).build(0, 3, withdraw=False)
    body4 = _frames(bytes(one4))[0][1]
    for cut in range(len(body4)):
        tr = Tracker(lay4)
        tr.update(body4[:cut])
        ok(tr.present in (0, 1, 2), f"truncated v4 UPDATE at {cut} does not raise")
    for cut in range(4, 2 + 2 + 21):  # inside the attributes: nothing may apply
        tr = Tracker(lay4)
        tr.update(body4[:cut])
        ok(tr.present == 0, f"v4 UPDATE cut inside attributes at {cut} applies nothing")

    # Unknown optional transitive attributes (short and extended length)
    # are skipped by their length.
    wl = (body4[0] << 8) | body4[1]
    alen = (body4[2 + wl] << 8) | body4[3 + wl]
    attrs = body4[4 + wl: 4 + wl + alen]
    extra = attr(F_OPT | F_TRANS, 250, b"\x01\x02\x03") + attr(F_OPT | F_TRANS | F_EXT, 251, b"\x00" * 300)
    nl = body4[4 + wl + alen:]
    crafted = struct.pack("!HH", 0, len(attrs) + len(extra)) + attrs + extra + nl
    tr = Tracker(lay4)
    ok(tr.update(crafted) and tr.present == 3, "unknown attributes skipped")

    # An attribute whose length runs past the attribute block.
    bad = struct.pack("!HH", 0, 5) + bytes([F_TRANS, A_ORIGIN, 200, 0, 0]) + nl
    tr = Tracker(lay4)
    ok(not tr.update(bad) and tr.errors == 1 and tr.present == 0, "attribute overrun rejected")
    # Total attribute length past the message.
    bad = struct.pack("!HH", 0, 400) + attrs
    tr = Tracker(lay4)
    ok(not tr.update(bad) and tr.present == 0, "attribute block overrun rejected")
    # Withdrawn length past the message.
    tr = Tracker(lay4)
    ok(not tr.update(struct.pack("!H", 900) + b"\x00" * 10), "withdrawn overrun rejected")
    # IPv4 prefix length 33.
    tr = Tracker(lay4)
    ok(not tr.update(struct.pack("!HH", 0, len(attrs)) + attrs + b"\x21\x0a\x00\x00\x00\x00"),
       "prefix length 33 rejected")
    # LOCAL_PREF with a wrong length.
    tr = Tracker(lay4)
    ok(not tr.update(struct.pack("!HH", 0, 6) + bytes([F_TRANS, A_LOCAL_PREF, 3, 0, 0, 1]) + nl),
       "LOCAL_PREF length 3 rejected")
    # VPN NLRI length below label + RD.
    vpn_bad = attr(F_OPT, A_MP_REACH, struct.pack("!HBB", 1, 128, 12) + b"\x00" * 12 + b"\x00" + b"\x40" + b"\x00" * 8)
    tr = Tracker(lay)
    ok(not tr.update(struct.pack("!HH", 0, len(vpn_bad)) + vpn_bad), "VPN NLRI length 64 rejected")
    # MP_REACH next hop length past the attribute.
    vpn_bad = attr(F_OPT, A_MP_REACH, struct.pack("!HBB", 1, 128, 200) + b"\x00" * 4)
    tr = Tracker(lay)
    ok(not tr.update(struct.pack("!HH", 0, len(vpn_bad)) + vpn_bad), "MP next hop overrun rejected")
    # Duplicate MP_REACH.
    good_mp = attr(F_OPT, A_MP_REACH, struct.pack("!HBB", 1, 128, 12) + b"\x00" * 13)
    tr = Tracker(lay)
    ok(not tr.update(struct.pack("!HH", 0, 2 * len(good_mp)) + good_mp + good_mp), "duplicate MP_REACH rejected")
    # NLRI outside the layout is counted, not trusted.
    tr = Tracker(lay4)
    out_of_layout = struct.pack("!HH", 0, len(attrs)) + attrs + b"\x18\xc0\x00\x02"
    ok(tr.update(out_of_layout) and tr.unknown == 1 and tr.present == 0, "192.0.2.0/24 counted as unknown")
    # End-of-RIB markers (RFC 4724 §2).
    tr = Tracker(lay4)
    ok(tr.update(b"\x00\x00\x00\x00") and tr.eor == 1, "IPv4 End-of-RIB")
    eor_vpn = attr(F_OPT, A_MP_UNREACH, struct.pack("!HB", 1, 128))
    tr = Tracker(lay)
    ok(tr.update(struct.pack("!HH", 0, len(eor_vpn)) + eor_vpn) and tr.eor == 1, "VPNv4 End-of-RIB")

    # Framing: bad length, bad marker, oversize, and a partial message.
    for raw, what in ((MARKER + b"\x00\x0a\x02", "length 10"), (MARKER + b"\x13\x88\x02", "length 5000"),
                      (b"\x00" * 16 + b"\x00\x13\x04", "bad marker")):
        fr = Framer()
        fr.feed(raw)
        try:
            fr.pop()
            ok(False, f"framer accepts {what}")
        except FramingError:
            ok(True, what)
    fr = Framer()
    fr.feed(KEEPALIVE[:10])
    ok(fr.pop() is None, "partial header waits")
    fr.feed(KEEPALIVE[10:] + KEEPALIVE)
    ok(fr.pop() == (T_KEEPALIVE, b"") and fr.pop() == (T_KEEPALIVE, b"") and fr.pop() is None, "two keepalives")

    # OPEN round trip and hostile OPENs.
    o = parse_open(open_msg(ASN, 180, "192.0.2.9", 1, 128)[HEADER:])
    ok(o["as"] == ASN and o["hold"] == 180 and o["bgp_id"] == "192.0.2.9", "OPEN round trip")
    ok({c["code"] for c in o["caps"]} == {1, 2, 65}, "OPEN capabilities")
    raw_open = open_msg(ASN, 180, "192.0.2.9", 1, 1)[HEADER:]
    for cut in range(len(raw_open)):
        try:
            parse_open(raw_open[:cut])
        except ParseError:
            pass
        checks += 1
    ok(route_refresh(1, 128) == MARKER + b"\x00\x17\x05\x00\x01\x00\x80", "ROUTE-REFRESH encoding")

    # Layout bounds.
    for fam, space, plen in (("v4", (1 << 24) + 1, 32), ("v4", 1 << 17, 24), ("vpnv4", 10 ** 10, 32)):
        try:
            Layout(fam, space, plen)
            ok(False, f"{fam} {space} /{plen} should not fit")
        except ValueError:
            ok(True, "layout bound")
    try:
        Encoder(Layout("v4", 10), "192.0.2.1", 100).build(5, 10, withdraw=False)
        ok(False, "range past the layout accepted")
    except ValueError:
        ok(True, "range bound")

    # gobgp neighbor -j shape tolerance.
    sample = [{"conf": {"neighbor_address": "198.51.100.1"},
               "afi_safis": [{"state": {"accepted": 7, "received": 9}}, {"state": {"accepted": 3}}]},
              {"state": {"neighbor_address": "198.51.100.2"}}]
    ok(peer_counts(sample) == {"198.51.100.1": 10, "198.51.100.2": 0}, "peer_counts")
    ok(peer_counts({"x": 1}) == {}, "peer_counts ignores other shapes")

    print(json.dumps({"event": "selftest", "ok": True, "checks": checks}))
    return 0


# --------------------------------------------------------------------------

def main() -> int:
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = p.add_subparsers(dest="cmd", required=True)

    def session_args(sp: argparse.ArgumentParser) -> None:
        sp.add_argument("--target", required=True, help="DUT address")
        sp.add_argument("--port", type=int, default=179)
        sp.add_argument("--bgp-id", required=True)
        sp.add_argument("--my-as", type=int, default=ASN)
        sp.add_argument("--hold", type=int, default=180)
        sp.add_argument("--family", choices=("v4", "vpnv4"), default="v4")
        sp.add_argument("--space", type=int, required=True, help="prefix index space shared by all peers")
        sp.add_argument("--v4-plen", type=int, default=32)
        sp.add_argument("--connect-timeout", type=float, default=60.0)

    g = sub.add_parser("gen", help="one sender")
    session_args(g)
    g.add_argument("--nexthop", required=True)
    g.add_argument("--start", type=int, default=0)
    g.add_argument("--count", type=int, required=True)
    g.add_argument("--local-pref", type=int, default=LP_BASE)
    g.add_argument("--per-update", type=int, default=0, help="max prefixes per UPDATE (0: as many as fit)")
    g.add_argument("--withdraw-label", choices=Layout.WITHDRAW_LABELS, default="announced",
                   help="VPN withdraw label field: the announced label, or 0x800000 (RFC 8277 §2.4)")

    s = sub.add_parser("sink", help="one route-reflector client receiver")
    session_args(s)
    s.add_argument("--expect-lp", type=int, default=None)
    s.add_argument("--read-bps", type=int, default=0, help="read at most this many bytes/s (slow receiver)")
    s.add_argument("--rcvbuf", type=int, default=0, help="SO_RCVBUF before connect (slow receiver)")
    s.add_argument("--progress", type=float, default=1.0, help="seconds between progress events (0: off)")

    t = sub.add_parser("time", help="time a command")
    t.add_argument("--repeat", type=int, default=1)
    t.add_argument("--label", default="")
    t.add_argument("--head", type=int, default=2048, help="stdout bytes to keep")
    t.add_argument("command", nargs=argparse.REMAINDER)

    pl = sub.add_parser("poll", help="poll per-peer accepted counts")
    pl.add_argument("--interval", type=float, default=0.5)
    pl.add_argument("--want", type=int, default=0)
    pl.add_argument("--peers", default="")
    pl.add_argument("command", nargs=argparse.REMAINDER)

    sub.add_parser("selftest")
    a = p.parse_args()
    if getattr(a, "command", None) and a.command[:1] == ["--"]:
        a.command = a.command[1:]
    try:
        return {"gen": cmd_gen, "sink": cmd_sink, "time": cmd_time, "poll": cmd_poll,
                "selftest": cmd_selftest}[a.cmd](a)
    except ValueError as e:
        emit("error", detail=str(e))
        return 2
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    sys.exit(main())
