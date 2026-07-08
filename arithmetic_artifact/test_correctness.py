"""
test_correctness.py
--------------------
Independent correctness checks, separate from the diagnostic experiment:

  1. Theorem 2 (AggVerify correctness) for a single signer, both for the
     vulnerable template and for CBAS-DSH:
         delta*P == h2*(Ri + h1*Ppub) + h3*Ui + h4*Xi
  2. The leakage equation (2) sanity check: for two repeated-query
     transcripts from the vulnerable template,
         delta1 - delta2 == h3(U1)*u1 - h3(U2)*u2   (mod q)

Run: python3 test_correctness.py
Exits non-zero (and prints which assertion failed) if anything is wrong.
"""

from p256_ops import ECPoint, P256_ORDER as Q
from cbas_template import KGC, Signer, sign_vulnerable, sign_dsh

P = ECPoint.generator()


def check_theorem3(name, signer, transcript):
    delta, h2, h3, h4 = transcript["delta"], transcript["h2"], transcript["h3"], transcript["h4"]
    lhs = delta * P
    rhs = (h2 * signer.Ri) + (h2 * signer.h1 * signer.kgc.Ppub) + (h3 * transcript["U"]) + (h4 * signer.Xi)
    ok = (lhs == rhs)
    print(f"[Theorem 2 / AggVerify correctness] {name}: {'PASS' if ok else 'FAIL'}")
    assert ok, f"Theorem 2 check failed for {name}"


def check_leakage_equation(signer, Mi):
    tr1 = sign_vulnerable(signer, Mi)
    tr2 = sign_vulnerable(signer, Mi)
    # h2, h4 must be identical across repeated queries on the same context (Lemma 1)
    assert tr1["h2"] == tr2["h2"], "Lemma 1 violated: h2 differs across repeated queries"
    assert tr1["h4"] == tr2["h4"], "Lemma 1 violated: h4 differs across repeated queries"
    lhs = (tr1["delta"] - tr2["delta"]) % Q
    rhs = (tr1["h3"] * tr1["ui"] - tr2["h3"] * tr2["ui"]) % Q
    ok = (lhs == rhs)
    print(f"[Leakage equation (2) sanity check]: {'PASS' if ok else 'FAIL'}")
    assert ok, "Leakage equation (2) does not hold in this implementation"
    # and the two transcripts must indeed be distinct (U1 != U2), as Lemma 1 assumes
    assert tr1["U"] != tr2["U"], "test setup error: nonces collided (astronomically unlikely)"


def check_dsh_repeat_immunity(signer, Mi, ctxi, Li):
    tr1 = sign_dsh(signer, Mi, ctxi, Li)
    tr2 = sign_dsh(signer, Mi, ctxi, Li)
    ok = (tr1["U"] == tr2["U"]) and (tr1["delta"] == tr2["delta"])
    print(f"[CBAS-DSH repeated-query determinism]: {'PASS' if ok else 'FAIL'}")
    assert ok, "CBAS-DSH did not reproduce an identical transcript on a repeated identical query"


def main():
    kgc = KGC()
    signer = Signer(IDi="OBU-test", kgc=kgc)

    tr_vuln = sign_vulnerable(signer, "test-message")
    check_theorem3("vulnerable template", signer, tr_vuln)

    tr_dsh = sign_dsh(signer, "test-message", "ctx-1", "batch-1")
    check_theorem3("CBAS-DSH", signer, tr_dsh)

    check_leakage_equation(signer, "repeated-message")
    check_dsh_repeat_immunity(signer, "repeated-message", "ctx-1", "batch-1")

    print("\nAll correctness checks passed.")


if __name__ == "__main__":
    main()
