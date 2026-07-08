"""
run_all_benchmarks.py
----------------------
One-command entry point that reproduces:
  - a Table-II-style operation-level benchmark (Tbpo, Tpbsm, Tpbpa, Trc,
    Tmeo, Tmeo*, Tsmec, Tpaec), written to table2_benchmark.csv
  - the Section VIII-A bounded-nonce diagnostic (B=2^16, k=2), written to
    bounded_nonce_results.csv (via bounded_nonce_experiment.py)

IMPORTANT (read before comparing numbers to the paper's Table II):
This artifact runs in pure Python (P-256 ops in p256_ops.py; BLS12-381
pairing via the pure-Python py_ecc library) inside a shared, resource-
limited sandbox. The paper's Table II numbers come from a native MIRACL
Core build on Apple Silicon. Pure-Python and pure-C/optimized-assembly
implementations of the same primitive routinely differ by 2-3 orders of
magnitude, and pairing operations in particular are far more sensitive
to this than plain EC scalar multiplication. Do NOT expect the absolute
millisecond values below to match Table II -- they won't, and that is
expected. What this artifact reproduces faithfully is:
  (a) the *relative* shape of the cost model (pairing >> GT exponentiation
      >> EC scalar multiplication >> EC point addition >> modular
      inversion/exponentiation), which is the qualitative claim the paper
      actually leans on ("pairing-free avoids the expensive operation"),
      and
  (b) the bounded-nonce diagnostic's 100%-recovery / DSH-immunity result,
      which is a correctness claim, not a performance claim, and is
      exactly reproducible regardless of host speed.

If you need numbers on the *same order of magnitude* as Table II, re-run
this artifact's p256_ops.py / pairing_and_modarith.py benchmarks with a
native library (e.g. swap p256_ops for `cryptography`'s OpenSSL-backed EC
group, and pairing_and_modarith for an actual MIRACL/AMCL binding) on your
own machine -- the CBAS-DSH / bounded-nonce logic in cbas_template.py and
bounded_nonce_experiment.py does not need to change, since it only calls
the ECPoint interface defined in p256_ops.py.
"""

import csv
import sys

from p256_ops import ECPoint, random_scalar, jacobian_add, G_JAC
import time


def bench_tsmec(n=200):
    Pg = ECPoint.generator()
    scalars = [random_scalar() for _ in range(n)]
    t0 = time.perf_counter()
    for s in scalars:
        _ = s * Pg
    t1 = time.perf_counter()
    return (t1 - t0) / n * 1000


def bench_tpaec(n=5000):
    cur = G_JAC
    t0 = time.perf_counter()
    for _ in range(n):
        cur = jacobian_add(cur, G_JAC)
    t1 = time.perf_counter()
    return (t1 - t0) / n * 1000


def main():
    from pairing_and_modarith import (
        bench_pairing, bench_gt_exp, bench_gt_mul,
        bench_mod_inverse, bench_mod_exp_light, bench_mod_exp_heavy,
    )

    print("=" * 70)
    print("TABLE II - style operation-level benchmark (this host, pure Python)")
    print("=" * 70)
    rows = [
        ("Tbpo", "BLS12-381 pairing", bench_pairing()),
        ("Tpbsm", "GT exponentiation", bench_gt_exp()),
        ("Tpbpa", "GT multiplication", bench_gt_mul()),
        ("Trc", "Modular inversion", bench_mod_inverse()),
        ("Tmeo", "Modular exponentiation", bench_mod_exp_light()),
        ("Tmeo*", "Heavy modular exponentiation", bench_mod_exp_heavy()),
        ("Tsmec", "NIST P-256 scalar multiplication", bench_tsmec()),
        ("Tpaec", "NIST P-256 point addition", bench_tpaec()),
    ]
    for sym, desc, ms in rows:
        print(f"  {sym:8s} {desc:38s} {ms:10.4f} ms")

    tbpo = dict((r[0], r[2]) for r in rows)["Tbpo"]
    tsmec = dict((r[0], r[2]) for r in rows)["Tsmec"]
    print(f"\n  Tbpo/Tsmec ratio on THIS host: {tbpo/tsmec:.2f}x "
          f"(paper's native-MIRACL host: 6.87x -- see module docstring)")

    with open("table2_benchmark.csv", "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["symbol", "operation", "ms_this_host"])
        w.writerows(rows)
    print("\nWritten to table2_benchmark.csv")

    print("\n" + "=" * 70)
    print("SECTION VIII-A - bounded-nonce diagnostic (B=2^16, k=2)")
    print("=" * 70)
    import bounded_nonce_experiment as bne
    sys.argv = ["bounded_nonce_experiment.py"]  # use its own defaults (trials=20, bits=16)
    bne.main()


if __name__ == "__main__":
    main()
