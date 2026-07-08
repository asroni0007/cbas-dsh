"""
bounded_nonce_experiment.py
----------------------------
Reproduces the two claims in Section VIII-A of the paper:

  1. "Under the observable-di experimental configuration, the reduced
      search returned the long-term key in every baseline run" -- the
      bounded-nonce diagnostic recovery of Theorem 1 (Eq. 3), run against
      the shared vulnerable linear-signer-side template (see
      cbas_template.py's module docstring for the normalization-level
      scope note).

  2. "CBAS-DSH produced no distinct repeated transcript because the same
      complete context deterministically yields the same nonce
      commitment." -- repeated same-context queries against CBAS-DSH.

Run: python3 bounded_nonce_experiment.py [--trials N] [--bits B]
Defaults match the paper: B = 2**16, k = 2 repeated queries per baseline.
"""

from __future__ import annotations
import argparse
import csv
import secrets
import time

from p256_ops import ECPoint, P256_ORDER as Q, inv_mod, jacobian_add, to_affine, G_JAC
from cbas_template import KGC, Signer, sign_vulnerable, sign_dsh, H, enc

P = ECPoint.generator()


def sign_vulnerable_bounded(signer: Signer, Mi: str, B: int):
    """Same template as sign_vulnerable(), but ui is drawn from the reduced
    space [0, B) to instantiate assumption A3 for this diagnostic run."""
    ui = secrets.randbelow(B)
    Ui = ui * P
    h2 = H(b"h2", signer.IDi.encode(), Mi.encode(), enc(signer.Xi))
    h3 = H(b"h3", enc(signer.Ri), enc(Ui))
    h4 = H(b"h4", signer.IDi.encode(), Mi.encode(), enc(signer.Ri))
    delta = (h2 * signer.di + h3 * ui + h4 * signer.xi) % Q
    return {"U": Ui, "delta": delta, "h2": h2, "h3": h3, "h4": h4, "ui": ui}


def bounded_search_recover_u(U_target: ECPoint, B: int):
    """Theorem 1's search step: find u in [0, B) with u*P == U_target.

    Uses B-1 incremental Jacobian point additions (cheap: no scalar mult
    per step), and compares each candidate against the target via
    cross-multiplication (ux*Z^2 == X, uy*Z^3 == Y) instead of converting
    to affine on every step, so only a single modular inversion (for the
    target's own affine coordinates) is needed for the whole search."""
    from p256_ops import O_JAC, P as FIELD_P
    ux, uy = U_target.affine()
    cur_jac = O_JAC
    for u in range(B):
        X, Y, Z = cur_jac.X, cur_jac.Y, cur_jac.Z
        if Z == 0:
            if u == 0:
                # U_target == infinity would mean ui = 0, excluded by Eq. 4's "1 +" offset
                # and not produced by the uniform sampler; skip explicitly.
                pass
        else:
            Z2 = (Z * Z) % FIELD_P
            Z3 = (Z2 * Z) % FIELD_P
            if X == (ux * Z2) % FIELD_P and Y == (uy * Z3) % FIELD_P:
                return u
        cur_jac = jacobian_add(cur_jac, G_JAC)
    return None


def theorem1_recover_xi(signer: Signer, transcript: dict, B: int):
    """Eq. 3: xi = (delta1 - h2*di - h3(U1)*u1) * h4^{-1} mod q, after
    recovering u1 via the bounded search above."""
    u1 = bounded_search_recover_u(transcript["U"], B)
    if u1 is None:
        return None, None
    h2, h3, h4, delta1 = transcript["h2"], transcript["h3"], transcript["h4"], transcript["delta"]
    xi_rec = ((delta1 - h2 * signer.di - h3 * u1) * inv_mod(h4, Q)) % Q
    return xi_rec, u1


def run_vulnerable_baseline_trials(name: str, n_trials: int, B: int):
    successes = 0
    timings = []
    for t in range(n_trials):
        kgc = KGC()
        signer = Signer(IDi=f"OBU-{name}-{t}", kgc=kgc)
        Mi = f"beacon-message-{t}"
        transcript = sign_vulnerable_bounded(signer, Mi, B)
        t0 = time.perf_counter()
        xi_rec, u1 = theorem1_recover_xi(signer, transcript, B)
        t1 = time.perf_counter()
        timings.append(t1 - t0)
        ok = (xi_rec == signer.xi)
        successes += int(ok)
    return successes, n_trials, sum(timings) / len(timings)


def run_dsh_repeated_query_check(n_trials: int):
    identical = 0
    for t in range(n_trials):
        kgc = KGC()
        signer = Signer(IDi=f"OBU-DSH-{t}", kgc=kgc)
        Mi = f"beacon-message-{t}"
        ctxi = f"session-{t}"
        Li = f"batch-{t}"
        tr1 = sign_dsh(signer, Mi, ctxi, Li)
        tr2 = sign_dsh(signer, Mi, ctxi, Li)  # k=2 repeated query, SAME complete context
        same = (tr1["U"] == tr2["U"]) and (tr1["delta"] == tr2["delta"])
        identical += int(same)
    return identical, n_trials


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--trials", type=int, default=20, help="trials per baseline (paper's diagnostic is illustrative, not a large-N statistical claim)")
    ap.add_argument("--bits", type=int, default=16, help="bounded nonce space B = 2**bits (paper default: 16)")
    ap.add_argument("--csv", type=str, default="bounded_nonce_results.csv")
    args = ap.parse_args()

    B = 2 ** args.bits
    print(f"Bounded-nonce diagnostic: B=2^{args.bits}={B}, k=2, trials={args.trials}\n")

    rows = []
    for name in ["Verma_et_al_template", "Zhu_et_al_template", "Qiao_et_al_template"]:
        succ, total, avg_t = run_vulnerable_baseline_trials(name, args.trials, B)
        pct = 100.0 * succ / total
        print(f"[vulnerable/{name}] key recovered in {succ}/{total} trials ({pct:.1f}%), "
              f"avg search+solve time {avg_t*1000:.1f} ms")
        rows.append({"scheme": name, "condition": "observable-di, B=2^%d" % args.bits,
                     "success_rate_pct": pct, "trials": total, "avg_ms": avg_t * 1000})

    identical, total = run_dsh_repeated_query_check(args.trials)
    pct = 100.0 * identical / total
    print(f"\n[CBAS-DSH] repeated same-context query produced an IDENTICAL transcript "
          f"(U1=U2, delta1=delta2) in {identical}/{total} trials ({pct:.1f}%) "
          f"-> repeated-query leakage equation (2) cannot be instantiated.")
    rows.append({"scheme": "CBAS-DSH", "condition": "repeated same-context query (k=2)",
                 "success_rate_pct": pct, "trials": total, "avg_ms": ""})

    with open(args.csv, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=["scheme", "condition", "success_rate_pct", "trials", "avg_ms"])
        w.writeheader()
        w.writerows(rows)
    print(f"\nResults written to {args.csv}")


if __name__ == "__main__":
    main()
