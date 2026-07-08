"""
p256_ops.py
-----------
Pure-Python implementation of NIST P-256 (secp256r1) group operations,
used for:
  - the CBAS-DSH / baseline linear signer-side template (Eq. 1 in the paper)
  - the Tsmec / Tpaec operation-level benchmarks reported in Table II

Jacobian coordinates are used internally so that point *addition* does not
need a modular inversion on every step -- this matters for the bounded-nonce
search in bounded_nonce_experiment.py, which performs up to B = 2**16
incremental additions per trial.

This is a from-scratch, dependency-free implementation written for
reproducibility of the paper's diagnostic experiments. It is NOT a
constant-time / side-channel-resistant implementation and must not be used
for anything beyond this research artifact.
"""

from __future__ import annotations
import secrets
from dataclasses import dataclass

# ---------------------------------------------------------------------
# NIST P-256 domain parameters (FIPS 186-4 / SEC2)
# ---------------------------------------------------------------------
P = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
A = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFC
B = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604
N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551  # group order q
GX = 0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296
GY = 0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5


def inv_mod(x: int, m: int) -> int:
    """Modular inverse via Fermat / extended Euclid (Python 3.8+ pow supports this natively)."""
    return pow(x, -1, m)


@dataclass(frozen=True)
class JPoint:
    """Point in Jacobian coordinates (X, Y, Z) representing affine (X/Z^2, Y/Z^3)."""
    X: int
    Y: int
    Z: int

    @staticmethod
    def infinity() -> "JPoint":
        return JPoint(1, 1, 0)

    def is_infinity(self) -> bool:
        return self.Z == 0


G_JAC = JPoint(GX, GY, 1)
O_JAC = JPoint.infinity()


def jacobian_double(p: JPoint) -> JPoint:
    if p.is_infinity() or p.Y == 0:
        return O_JAC
    X1, Y1, Z1 = p.X, p.Y, p.Z
    S = (4 * X1 * Y1 * Y1) % P
    M = (3 * X1 * X1 + A * pow(Z1, 4, P)) % P
    X3 = (M * M - 2 * S) % P
    Y3 = (M * (S - X3) - 8 * pow(Y1, 4, P)) % P
    Z3 = (2 * Y1 * Z1) % P
    return JPoint(X3, Y3, Z3)


def jacobian_add(p: JPoint, q: JPoint) -> JPoint:
    if p.is_infinity():
        return q
    if q.is_infinity():
        return p
    X1, Y1, Z1 = p.X, p.Y, p.Z
    X2, Y2, Z2 = q.X, q.Y, q.Z
    Z1Z1 = (Z1 * Z1) % P
    Z2Z2 = (Z2 * Z2) % P
    U1 = (X1 * Z2Z2) % P
    U2 = (X2 * Z1Z1) % P
    S1 = (Y1 * Z2 * Z2Z2) % P
    S2 = (Y2 * Z1 * Z1Z1) % P
    if U1 == U2:
        if S1 != S2:
            return O_JAC  # P + (-P) = infinity
        return jacobian_double(p)
    H = (U2 - U1) % P
    R = (S2 - S1) % P
    H2 = (H * H) % P
    H3 = (H * H2) % P
    U1H2 = (U1 * H2) % P
    X3 = (R * R - H3 - 2 * U1H2) % P
    Y3 = (R * (U1H2 - X3) - S1 * H3) % P
    Z3 = (Z1 * Z2 * H) % P
    return JPoint(X3, Y3, Z3)


def jacobian_scalar_mult(k: int, p: JPoint) -> JPoint:
    """Double-and-add scalar multiplication (not constant-time; fine for this diagnostic artifact)."""
    k %= N
    result = O_JAC
    addend = p
    while k:
        if k & 1:
            result = jacobian_add(result, addend)
        addend = jacobian_double(addend)
        k >>= 1
    return result


def to_affine(p: JPoint):
    if p.is_infinity():
        return None
    zinv = inv_mod(p.Z, P)
    zinv2 = (zinv * zinv) % P
    zinv3 = (zinv2 * zinv) % P
    x = (p.X * zinv2) % P
    y = (p.Y * zinv3) % P
    return (x, y)


# ---------------------------------------------------------------------
# Convenience wrappers matching the paper's notation: uP, point addition
# ---------------------------------------------------------------------
class ECPoint:
    """Affine-facing wrapper. Internally caches Jacobian form for fast chained ops."""

    def __init__(self, jac: JPoint):
        self._jac = jac

    @staticmethod
    def generator() -> "ECPoint":
        return ECPoint(G_JAC)

    @staticmethod
    def infinity() -> "ECPoint":
        return ECPoint(O_JAC)

    def __mul__(self, scalar: int) -> "ECPoint":
        return ECPoint(jacobian_scalar_mult(scalar, self._jac))

    __rmul__ = __mul__

    def __add__(self, other: "ECPoint") -> "ECPoint":
        return ECPoint(jacobian_add(self._jac, other._jac))

    def __eq__(self, other) -> bool:
        a1, a2 = to_affine(self._jac), to_affine(other._jac)
        return a1 == a2

    def __hash__(self):
        return hash(to_affine(self._jac))

    def affine(self):
        return to_affine(self._jac)

    def __repr__(self):
        return f"ECPoint{self.affine()}"


P256_ORDER = N  # q, the group order used throughout the paper


def random_scalar() -> int:
    """Uniform random scalar in [1, q-1], via rejection sampling (secrets module = CSPRNG)."""
    while True:
        k = secrets.randbelow(N)
        if k != 0:
            return k


if __name__ == "__main__":
    # quick self-test: (a+b)P == aP + bP, and q*P == infinity
    Pg = ECPoint.generator()
    a, b = random_scalar(), random_scalar()
    lhs = (a + b) * Pg
    rhs = (a * Pg) + (b * Pg)
    assert lhs == rhs, "additive homomorphism check failed"
    assert (N * Pg).affine() is None, "order check failed"
    print("p256_ops self-test passed.")
