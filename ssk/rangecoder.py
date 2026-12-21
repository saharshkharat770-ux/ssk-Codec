"""SSK Custom Entropy Coders: Exact 32-bit Integer Range Coding & Context Mixing.

Implements three strictly reversible, zero-floating-point-drift arithmetic-range coders:
  1. ssk_rc_o0 — Adaptive Order-0 Range Coder (256-symbol sliding frequency table)
  2. ssk_rc_o1 — Adaptive Order-1 Markov Range Coder (previous-byte conditioned)
  3. ssk_cm2   — Adaptive Context-Mixing Range Coder (Order-0 + Order-1 + Sparse Order-2)
                 using symmetric integer-scaled linear probability blending and online
                 Brier/log-loss-directed weight adaptation.

All arithmetic is integer-only (uint32 range state, 16-bit cumulative frequency scale),
guaranteeing bit-exact Decode(Encode(x)) == x across platforms.
"""

from __future__ import annotations

import struct

_MASK32 = 0xFFFFFFFF
_TOP = 1 << 24
_BOT = 1 << 16


class _RangeEncoder:
    """Carry-free classic Subbotin/Martin 32-bit range encoder."""

    __slots__ = ("low", "range", "out")

    def __init__(self) -> None:
        self.low = 0
        self.range = _MASK32
        self.out = bytearray()

    def encode_freq(self, cum_freq: int, sym_freq: int, total_freq: int) -> None:
        r = self.range // total_freq
        self.low = (self.low + cum_freq * r) & _MASK32
        self.range = sym_freq * r
        while True:
            if ((self.low ^ (self.low + self.range)) & _MASK32) < _TOP:
                self.out.append((self.low >> 24) & 0xFF)
                self.low = (self.low << 8) & _MASK32
                self.range = (self.range << 8) & _MASK32
            elif self.range < _BOT:
                self.range = ((-self.low) & (_BOT - 1)) & _MASK32
                if self.range == 0:
                    self.range = _BOT
                self.out.append((self.low >> 24) & 0xFF)
                self.low = (self.low << 8) & _MASK32
                self.range = (self.range << 8) & _MASK32
            else:
                break

    def finish(self) -> bytes:
        for _ in range(4):
            self.out.append((self.low >> 24) & 0xFF)
            self.low = (self.low << 8) & _MASK32
        return bytes(self.out)


class _RangeDecoder:
    """Matching 32-bit range decoder synchronized identically with _RangeEncoder."""

    __slots__ = ("low", "range", "code", "data", "pos", "n")

    def __init__(self, data: bytes) -> None:
        self.low = 0
        self.range = _MASK32
        self.data = data
        self.n = len(data)
        self.pos = 0
        self.code = 0
        for _ in range(4):
            self.code = ((self.code << 8) | self._next_byte()) & _MASK32

    def _next_byte(self) -> int:
        if self.pos < self.n:
            b = self.data[self.pos]
            self.pos += 1
            return b
        return 0

    def get_target(self, total_freq: int) -> int:
        r = self.range // total_freq
        diff = (self.code - self.low) & _MASK32
        t = diff // r
        if t >= total_freq:
            t = total_freq - 1
        return t

    def decode_update(self, cum_freq: int, sym_freq: int, total_freq: int) -> None:
        r = self.range // total_freq
        self.low = (self.low + cum_freq * r) & _MASK32
        self.range = sym_freq * r
        while True:
            if ((self.low ^ (self.low + self.range)) & _MASK32) < _TOP:
                self.low = (self.low << 8) & _MASK32
                self.range = (self.range << 8) & _MASK32
                self.code = ((self.code << 8) | self._next_byte()) & _MASK32
            elif self.range < _BOT:
                self.range = ((-self.low) & (_BOT - 1)) & _MASK32
                if self.range == 0:
                    self.range = _BOT
                self.low = (self.low << 8) & _MASK32
                self.range = (self.range << 8) & _MASK32
                self.code = ((self.code << 8) | self._next_byte()) & _MASK32
            else:
                break


class _AdaptiveFreqTable:
    """256-symbol adaptive frequency table with periodic halving (max total <= 32768)."""

    __slots__ = ("freq", "total", "max_total", "step")

    def __init__(self, max_total: int = 16384, step: int = 16) -> None:
        self.freq = [1] * 256
        self.total = 256
        self.max_total = max_total
        self.step = step

    def cum_and_freq(self, sym: int) -> tuple[int, int]:
        return sum(self.freq[:sym]), self.freq[sym]

    def find_symbol(self, target: int) -> tuple[int, int, int]:
        acc = 0
        freq = self.freq
        for s in range(256):
            f = freq[s]
            if acc + f > target:
                return s, acc, f
            acc += f
        return 255, acc - freq[255], freq[255]

    def update(self, sym: int) -> None:
        self.freq[sym] += self.step
        self.total += self.step
        if self.total >= self.max_total:
            new_total = 0
            freq = self.freq
            for i in range(256):
                v = (freq[i] + 1) >> 1
                freq[i] = v
                new_total += v
            self.total = new_total


def encode_rc_o0(data: bytes) -> bytes:
    """Compress bytes using SSK Adaptive Order-0 Range Coder."""
    n = len(data)
    enc = _RangeEncoder()
    model = _AdaptiveFreqTable(max_total=16384, step=16)
    for b in data:
        cum, sf = model.cum_and_freq(b)
        enc.encode_freq(cum, sf, model.total)
        model.update(b)
    return struct.pack("<I", n) + enc.finish()


def decode_rc_o0(payload: bytes) -> bytes:
    """Decompress SSK Adaptive Order-0 Range Coder payload."""
    (n,) = struct.unpack_from("<I", payload, 0)
    if n == 0:
        return b""
    dec = _RangeDecoder(payload[4:])
    model = _AdaptiveFreqTable(max_total=16384, step=16)
    out = bytearray(n)
    for i in range(n):
        t = dec.get_target(model.total)
        sym, cum, sf = model.find_symbol(t)
        dec.decode_update(cum, sf, model.total)
        model.update(sym)
        out[i] = sym
    return bytes(out)


def encode_rc_o1(data: bytes) -> bytes:
    """Compress bytes using SSK Adaptive Order-1 Markov Range Coder."""
    n = len(data)
    enc = _RangeEncoder()
    models: list[_AdaptiveFreqTable | None] = [None] * 256
    prev = 0
    for b in data:
        m = models[prev]
        if m is None:
            m = _AdaptiveFreqTable(max_total=8192, step=32)
            models[prev] = m
        cum, sf = m.cum_and_freq(b)
        enc.encode_freq(cum, sf, m.total)
        m.update(b)
        prev = b
    return struct.pack("<I", n) + enc.finish()


def decode_rc_o1(payload: bytes) -> bytes:
    """Decompress SSK Adaptive Order-1 Markov Range Coder payload."""
    (n,) = struct.unpack_from("<I", payload, 0)
    if n == 0:
        return b""
    dec = _RangeDecoder(payload[4:])
    models: list[_AdaptiveFreqTable | None] = [None] * 256
    out = bytearray(n)
    prev = 0
    for i in range(n):
        m = models[prev]
        if m is None:
            m = _AdaptiveFreqTable(max_total=8192, step=32)
            models[prev] = m
        t = dec.get_target(m.total)
        sym, cum, sf = m.find_symbol(t)
        dec.decode_update(cum, sf, m.total)
        m.update(sym)
        out[i] = sym
        prev = sym
    return bytes(out)


class _SparseContext:
    """Lightweight sparse counter map for Order-2 context mixing."""

    __slots__ = ("counts", "total")

    def __init__(self) -> None:
        self.counts: dict[int, int] = {}
        self.total = 0

    def update(self, sym: int) -> None:
        c = self.counts.get(sym, 0) + 1
        self.counts[sym] = c
        self.total += 1
        if self.total >= 512:
            nt = 0
            for k in list(self.counts.keys()):
                nv = self.counts[k] >> 1
                if nv == 0:
                    del self.counts[k]
                else:
                    self.counts[k] = nv
                    nt += nv
            self.total = nt


def _cm2_mix_probs(
    m0: list[int],
    m1_counts: dict[int, int] | None,
    m1_total: int,
    m2_counts: dict[int, int] | None,
    m2_total: int,
    w0: int,
    w1: int,
    w2: int,
) -> tuple[list[int], int]:
    """Exact integer-only mixture of Order-0, Order-1, and Order-2 distributions.

    Returns (probs[256], total) with every probs[s] >= 1 and total < 2^16.
    """
    # Normalize each model to scale 256 (using integer math only) so weights are fair.
    s0_sum = sum(m0)
    probs = [0] * 256
    # Fast base from Order-0 + Laplace smoothing floor of 1
    e_w1 = w1 if (m1_counts and m1_total > 0) else 0
    e_w2 = w2 if (m2_counts and m2_total > 0) else 0
    denom_scale = 256

    for s in range(256):
        p0 = (m0[s] * denom_scale) // s0_sum
        val = w0 * p0
        if e_w1:
            c1 = m1_counts.get(s, 0)  # type: ignore[union-attr]
            val += e_w1 * ((c1 * denom_scale) // (m1_total + 1))
        if e_w2:
            c2 = m2_counts.get(s, 0)  # type: ignore[union-attr]
            val += e_w2 * ((c2 * denom_scale) // (m2_total + 1))
        probs[s] = (val >> 4) + 1
    return probs, sum(probs)


def _cm2_update_weights(
    w: list[int],
    sym: int,
    m0: list[int],
    m1_counts: dict[int, int] | None,
    m1_total: int,
    m2_counts: dict[int, int] | None,
    m2_total: int,
) -> None:
    """Symmetric online reward for whichever context model predicted `sym` sharpest."""
    s0 = (m0[sym] * 256) // sum(m0)
    s1 = ((m1_counts.get(sym, 0) * 256) // (m1_total + 1)) if (m1_counts and m1_total > 0) else -1
    s2 = ((m2_counts.get(sym, 0) * 256) // (m2_total + 1)) if (m2_counts and m2_total > 0) else -1
    best = max(s0, s1, s2)
    if s2 == best and s2 > 0:
        w[2] = min(96, w[2] + 2)
    elif s1 == best and s1 > 0:
        w[1] = min(64, w[1] + 1)
    elif s0 == best:
        w[0] = min(48, w[0] + 1)
    # Periodic decay to keep weights bounded and responsive
    if w[0] + w[1] + w[2] > 140:
        w[0] = max(2, (w[0] + 1) >> 1)
        w[1] = max(4, (w[1] + 1) >> 1)
        w[2] = max(6, (w[2] + 1) >> 1)


def encode_cm2(data: bytes) -> bytes:
    """Compress bytes using SSK-CM2 Adaptive Context-Mixing Range Coder.

    Combines Order-0 dense table + Order-1 sparse + Order-2 sparse context with
    symmetric online integer weight adaptation. Zero floating point.
    """
    n = len(data)
    enc = _RangeEncoder()
    m0 = [1] * 256
    m0_total = 256
    m1: dict[int, _SparseContext] = {}
    m2: dict[tuple[int, int], _SparseContext] = {}
    weights = [4, 12, 24]  # initial priors [w0, w1, w2]
    p1 = 0
    p2 = 0

    for b in data:
        c1 = m1.get(p1)
        c2 = m2.get((p2, p1))
        probs, total = _cm2_mix_probs(
            m0,
            c1.counts if c1 else None,
            c1.total if c1 else 0,
            c2.counts if c2 else None,
            c2.total if c2 else 0,
            weights[0],
            weights[1],
            weights[2],
        )
        cum = sum(probs[:b])
        enc.encode_freq(cum, probs[b], total)

        # Update weights and models strictly identically on encoder & decoder
        _cm2_update_weights(
            weights,
            b,
            m0,
            c1.counts if c1 else None,
            c1.total if c1 else 0,
            c2.counts if c2 else None,
            c2.total if c2 else 0,
        )
        m0[b] += 4
        m0_total += 4
        if m0_total >= 16384:
            nt = 0
            for i in range(256):
                nv = (m0[i] + 1) >> 1
                m0[i] = nv
                nt += nv
            m0_total = nt

        if c1 is None:
            c1 = _SparseContext()
            m1[p1] = c1
        c1.update(b)

        k2 = (p2, p1)
        if c2 is None:
            if len(m2) < 8192:  # bound memory deterministically
                c2 = _SparseContext()
                m2[k2] = c2
        else:
            c2.update(b)

        p2, p1 = p1, b

    return struct.pack("<I", n) + enc.finish()


def decode_cm2(payload: bytes) -> bytes:
    """Decompress SSK-CM2 payload bit-exactly."""
    (n,) = struct.unpack_from("<I", payload, 0)
    if n == 0:
        return b""
    dec = _RangeDecoder(payload[4:])
    m0 = [1] * 256
    m0_total = 256
    m1: dict[int, _SparseContext] = {}
    m2: dict[tuple[int, int], _SparseContext] = {}
    weights = [4, 12, 24]
    p1 = 0
    p2 = 0
    out = bytearray(n)

    for i in range(n):
        c1 = m1.get(p1)
        c2 = m2.get((p2, p1))
        probs, total = _cm2_mix_probs(
            m0,
            c1.counts if c1 else None,
            c1.total if c1 else 0,
            c2.counts if c2 else None,
            c2.total if c2 else 0,
            weights[0],
            weights[1],
            weights[2],
        )
        target = dec.get_target(total)
        acc = 0
        sym = 255
        cum = 0
        sf = probs[255]
        for s in range(256):
            f = probs[s]
            if acc + f > target:
                sym = s
                cum = acc
                sf = f
                break
            acc += f
        dec.decode_update(cum, sf, total)
        out[i] = sym

        _cm2_update_weights(
            weights,
            sym,
            m0,
            c1.counts if c1 else None,
            c1.total if c1 else 0,
            c2.counts if c2 else None,
            c2.total if c2 else 0,
        )
        m0[sym] += 4
        m0_total += 4
        if m0_total >= 16384:
            nt = 0
            for idx in range(256):
                nv = (m0[idx] + 1) >> 1
                m0[idx] = nv
                nt += nv
            m0_total = nt

        if c1 is None:
            c1 = _SparseContext()
            m1[p1] = c1
        c1.update(sym)

        k2 = (p2, p1)
        if c2 is None:
            if len(m2) < 8192:
                c2 = _SparseContext()
                m2[k2] = c2
        else:
            c2.update(sym)

        p2, p1 = p1, sym

    return bytes(out)
