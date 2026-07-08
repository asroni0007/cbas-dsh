"""
cbas_template.py
-----------------
Implements the *normalized linear signer-side template* (paper Eq. 1,
Section III-B/D) that Verma et al. [12], Zhu et al. [13], and Qiao et al. [14]
are shown to share after normalization, plus the proposed CBAS-DSH hardening
(Section VII).

Scope note (see README.md): the paper's own normalization argument
(Section III-D) is that all three baselines reduce, after a purely notational
rewrite, to the same skeleton

    delta_i = h2,i * d_i + h3,i * u_i + h4,i * x_i  mod q

This artifact implements that shared skeleton directly -- i.e. it tests the
*template-level* diagnostic (repeated-query leakage / DNG hardening), which
is what Section IV-B's leakage equation (2) and Section VIII-A's experiment
are about. It does not re-derive each of [12]-[14]'s original certificate
/ signature equations from scratch (their exact per-paper hash definitions
are not reproduced in the manuscript itself either -- see Section III-D:
"the per-paper coefficient identities ... are listed in the supplementary
artifact"). Extending this file with the three papers' literal equations is
straightforward but requires the original papers' exact hash definitions as
a separate input; the file is structured so that only `sign_vulnerable()`'s
h2/h3/h4 derivation would need replacing per baseline.
"""

from __future__ import annotations
import hashlib
import hmac
import secrets
from dataclasses import dataclass, field

from p256_ops import ECPoint, P256_ORDER as Q, random_scalar


def H(*parts: bytes) -> int:
    """Generic hash-to-scalar: SHA-256 over length-delimited concatenation, reduced mod q."""
    h = hashlib.sha256()
    for p in parts:
        h.update(len(p).to_bytes(8, "big"))
        h.update(p)
    return int.from_bytes(h.digest(), "big") % Q


def enc(*parts) -> bytes:
    """Injective length-delimited encoding, as in the paper's Eq. 4 enc(.)."""
    out = b""
    for p in parts:
        if isinstance(p, ECPoint):
            b = str(p.affine()).encode()
        elif isinstance(p, int):
            b = p.to_bytes(32, "big")
        elif isinstance(p, str):
            b = p.encode()
        else:
            b = bytes(p)
        out += len(b).to_bytes(8, "big") + b
    return out


P = ECPoint.generator()


@dataclass
class KGC:
    """Certificate authority: holds the master secret s, Ppub = sP."""
    s: int = field(default_factory=random_scalar)

    def __post_init__(self):
        self.Ppub = self.s * P

    def issue_certificate(self, IDi: str, tag_cert: str = "cert"):
        ri = random_scalar()
        Ri = ri * P
        h1 = H(tag_cert.encode(), IDi.encode(), enc(Ri), enc(self.Ppub))
        di = (ri + self.s * h1) % Q
        return di, Ri, h1


@dataclass
class Signer:
    """A vehicle/OBU: has a long-term key pair and a certificate from the KGC."""
    IDi: str
    kgc: KGC
    xi: int = field(default_factory=random_scalar)

    def __post_init__(self):
        self.Xi = self.xi * P
        self.di, self.Ri, self.h1 = self.kgc.issue_certificate(self.IDi)


# ---------------------------------------------------------------------
# "Vulnerable" baseline: probabilistic nonce, undifferentiated hash calls.
# Stands in for the shared template of Verma et al. / Zhu et al. / Qiao et
# al. after normalization (Section III-D).
# ---------------------------------------------------------------------
def sign_vulnerable(signer: Signer, Mi: str):
    ui = random_scalar()                      # PROBABILISTIC nonce  <-- the vulnerability
    Ui = ui * P
    h2 = H(b"h2", signer.IDi.encode(), Mi.encode(), enc(signer.Xi))
    h3 = H(b"h3", enc(signer.Ri), enc(Ui))     # depends on Ui, as required by Section III-B
    h4 = H(b"h4", signer.IDi.encode(), Mi.encode(), enc(signer.Ri))
    delta = (h2 * signer.di + h3 * ui + h4 * signer.xi) % Q
    return {"U": Ui, "delta": delta, "h2": h2, "h3": h3, "h4": h4, "ui": ui}


# ---------------------------------------------------------------------
# CBAS-DSH: deterministic nonce generation (Eq. 4) + domain-separated
# hashing (Section VI/VII).
# ---------------------------------------------------------------------
def dsh_prf_key(signer: Signer) -> bytes:
    return hashlib.sha256(b"tag_prf" + signer.xi.to_bytes(32, "big")).digest()


def sign_dsh(signer: Signer, Mi: str, ctxi: str, Li: str):
    Ki = dsh_prf_key(signer)
    msg = enc("tag_nonce", signer.IDi, signer.Xi, signer.Ri, signer.kgc.Ppub, Mi, ctxi, Li)
    mac = hmac.new(Ki, msg, hashlib.sha256).digest()
    ui = 1 + (int.from_bytes(mac, "big") % (Q - 1))     # Eq. 4
    Ui = ui * P
    h2 = H(b"tag_sign,2", signer.IDi.encode(), Mi.encode(), enc(signer.Xi))
    h3 = H(b"tag_sign,3", enc(signer.Ri), enc(Ui))
    h4 = H(b"tag_sign,4", signer.IDi.encode(), Mi.encode(), enc(signer.Ri))
    delta = (h2 * signer.di + h3 * ui + h4 * signer.xi) % Q
    return {"U": Ui, "delta": delta, "h2": h2, "h3": h3, "h4": h4, "ui": ui}
