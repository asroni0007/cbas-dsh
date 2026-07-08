"""
pairing_and_modarith.py
------------------------
Benchmarks for the pairing-based and generic modular-arithmetic rows of
Table II (Tbpo, Tpbsm, Tpbpa, Trc, Tmeo, Tmeo*). These exist purely as a
*cost reference point* -- CBAS-DSH itself is pairing-free (Section VII);
the pairing numbers are only needed to compute the Tbpo/Tsmec ratio quoted
in the paper's Conclusion (~6.87x on the original MIRACL/AMCL host).

Uses py_ecc (pip install py_ecc), a widely used pure-Python BLS12-381
implementation (used by, e.g., the Ethereum consensus-layer reference
implementations), purely as a benchmarking backend.
"""

from __future__ import annotations
import time
from py_ecc.bls12_381 import G1, G2, pairing, multiply, add, curve_order, FQ12
import secrets

MOD_BITS = 256
MOD_P = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF  # P-256 field, reused as a generic 256-bit modulus for Trc/Tmeo


def _rand_scalar():
    return secrets.randbelow(curve_order - 1) + 1


def bench_pairing(n=3):
    """Tbpo: one BLS12-381 pairing e(G1, G2)."""
    g1 = multiply(G1, _rand_scalar())
    g2 = multiply(G2, _rand_scalar())
    t0 = time.perf_counter()
    for _ in range(n):
        pairing(g2, g1)
    t1 = time.perf_counter()
    return (t1 - t0) / n * 1000


def bench_gt_exp(n=3):
    """Tpbsm: exponentiation in GT (the pairing target group)."""
    g1 = multiply(G1, _rand_scalar())
    g2 = multiply(G2, _rand_scalar())
    gt = pairing(g2, g1)
    e = _rand_scalar()
    t0 = time.perf_counter()
    for _ in range(n):
        gt ** e
    t1 = time.perf_counter()
    return (t1 - t0) / n * 1000


def bench_gt_mul(n=50):
    """Tpbpa: multiplication in GT."""
    g1 = multiply(G1, _rand_scalar())
    g2 = multiply(G2, _rand_scalar())
    gt1 = pairing(g2, g1)
    gt2 = pairing(multiply(G2, _rand_scalar()), multiply(G1, _rand_scalar()))
    t0 = time.perf_counter()
    for _ in range(n):
        gt1 * gt2
    t1 = time.perf_counter()
    return (t1 - t0) / n * 1000


def bench_mod_inverse(n=2000):
    """Trc: one modular inversion mod a 256-bit prime (Fermat via pow(x,-1,m))."""
    xs = [secrets.randbelow(MOD_P - 2) + 1 for _ in range(n)]
    t0 = time.perf_counter()
    for x in xs:
        pow(x, -1, MOD_P)
    t1 = time.perf_counter()
    return (t1 - t0) / n * 1000


def bench_mod_exp_light(n=500, exp_bits=32):
    """Tmeo: modular exponentiation with a short (32-bit) exponent."""
    base = secrets.randbelow(MOD_P - 2) + 1
    exps = [secrets.randbelow(2**exp_bits) for _ in range(n)]
    t0 = time.perf_counter()
    for e in exps:
        pow(base, e, MOD_P)
    t1 = time.perf_counter()
    return (t1 - t0) / n * 1000


def bench_mod_exp_heavy(n=50, exp_bits=256):
    """Tmeo*: heavy modular exponentiation with a full 256-bit exponent."""
    base = secrets.randbelow(MOD_P - 2) + 1
    exps = [secrets.randbelow(2**exp_bits) for _ in range(n)]
    t0 = time.perf_counter()
    for e in exps:
        pow(base, e, MOD_P)
    t1 = time.perf_counter()
    return (t1 - t0) / n * 1000


if __name__ == "__main__":
    print("Tbpo  (BLS12-381 pairing):        %.4f ms" % bench_pairing())
    print("Tpbsm (GT exponentiation):        %.4f ms" % bench_gt_exp())
    print("Tpbpa (GT multiplication):        %.4f ms" % bench_gt_mul())
    print("Trc   (modular inversion):        %.4f ms" % bench_mod_inverse())
    print("Tmeo  (modular exponentiation):   %.4f ms" % bench_mod_exp_light())
    print("Tmeo* (heavy modular exp.):       %.4f ms" % bench_mod_exp_heavy())
