# CBAS-DSH Runnable Artifact (Paper #1571300194)

This package fills the gap flagged during the camera-ready review: the
manuscript states in Section VIII-A that "a runnable implementation is
provided as a supplementary artifact," but the previously-supplied
`SC_P2` package only contained a ProVerif symbolic model and a toy
(q=101, non-cryptographic) educational Streamlit UI. **This package is
that missing runnable implementation** for:

- the bounded-nonce diagnostic recovery experiment (Section VIII-A,
  Theorem 1), run at the paper's exact parameters (B = 2^16, k = 2), and
- an operation-level benchmark in the style of Table II.

## Quick start

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt

python3 test_correctness.py        # ~1 second, independent correctness checks
python3 bounded_nonce_experiment.py  # ~20-30 seconds, reproduces Section VIII-A's claims
python3 run_all_benchmarks.py        # ~60-90 seconds, Table-II-style benchmark + the above
```

Expected output of `bounded_nonce_experiment.py` (numbers will vary slightly
run to run because trials use fresh random keys, but the success rates
should always read 100%):

```
[vulnerable/Verma_et_al_template] key recovered in 20/20 trials (100.0%), ...
[vulnerable/Zhu_et_al_template]   key recovered in 20/20 trials (100.0%), ...
[vulnerable/Qiao_et_al_template]  key recovered in 20/20 trials (100.0%), ...
[CBAS-DSH] repeated same-context query produced an IDENTICAL transcript
           (U1=U2, delta1=delta2) in 20/20 trials (100.0%)
```

This exactly reproduces the paper's Section VIII-A sentence: *"the reduced
search returned the long-term key in every baseline run... CBAS-DSH
produced no distinct repeated transcript."*

## Files

| File | Purpose |
|---|---|
| `p256_ops.py` | From-scratch NIST P-256 group arithmetic (Jacobian coordinates), self-tested. No external EC dependency. |
| `cbas_template.py` | The normalized linear signer-side template (Eq. 1), the "vulnerable" (probabilistic-nonce) baseline, and CBAS-DSH (Eq. 4 deterministic nonce + domain-separated hashing). |
| `bounded_nonce_experiment.py` | Reproduces Section VIII-A: Theorem-1 bounded-nonce recovery against the vulnerable template, and the repeated-query determinism check for CBAS-DSH. |
| `pairing_and_modarith.py` | Benchmarks Tbpo/Tpbsm/Tpbpa (via `py_ecc`'s BLS12-381) and Trc/Tmeo/Tmeo* (generic modular arithmetic). |
| `run_all_benchmarks.py` | One-command entry point: Table-II-style benchmark + the bounded-nonce experiment, with CSV output. |
| `test_correctness.py` | Independent sanity checks: Theorem 3 (AggVerify correctness) and the leakage equation (2), for both the vulnerable template and CBAS-DSH. |

## Scope and honesty notes -- please read before citing these numbers

**1. Template-level abstraction, not three separate original protocols.**
This artifact implements the paper's own claim (Section III-D): after
normalization, Verma et al. / Zhu et al. / Qiao et al. all reduce to the
same linear skeleton `delta_i = h2*di + h3*ui + h4*xi mod q`. The three
"vulnerable/*_template" results in the experiment are that shared skeleton
under three independently-keyed signer instances, **not** a literal
line-by-line re-implementation of each paper's original certificate and
hash definitions (those exact per-paper hash inputs are not reproduced in
the manuscript itself either; Section III-D explicitly defers them to "the
supplementary artifact"). If you need the literal per-paper equations,
`sign_vulnerable()` / `sign_vulnerable_bounded()` in `cbas_template.py` /
`bounded_nonce_experiment.py` are the only functions that would need
per-baseline hash definitions substituted in.

**2. Table II numbers will NOT match this artifact's output, by design.**
The paper's Table II was measured with a native MIRACL Core build on
Apple Silicon. This artifact uses a from-scratch pure-Python P-256
implementation and the pure-Python `py_ecc` library for BLS12-381 pairing,
running inside a shared sandbox -- routinely 100-1000x slower than
optimized C, and pairing operations are hit hardest. On this host, Tbpo
(pairing) measured in the multi-second range instead of ~1.26 ms. This is
expected and does not affect the paper's argument, which only needs the
*relative* ordering (pairing >> scalar multiplication >> point addition)
and is explicit in the paper text that absolute numbers are host-specific
and meant to be rescaled (Section VIII-B). If a reviewer or the track
chair wants numbers on the same order of magnitude as Table II, re-run
`pairing_and_modarith.py` after swapping in a native pairing library
(e.g. an actual MIRACL/AMCL Python binding) -- `p256_ops.py`'s `ECPoint`
interface does not need to change for the rest of the code to keep working.

**3. What is a correctness claim vs. a performance claim.**
The bounded-nonce experiment's 100% figures are a **correctness** claim
(does the documented algebra recover the key / does DNG produce identical
transcripts) and are exactly reproducible on any machine, unlike the
timing numbers, which are a **performance** claim and are host-dependent.

**4. Not constant-time.** `p256_ops.py` is written for clarity and
reproducibility of this diagnostic, not for side-channel resistance. Do
not reuse it outside this research artifact.

## Relationship to the other supplementary files

- `Proverif/cbas_qiao_dsh_fixed_secrecy.pv` (from `SC_P2`) is a separate,
  symbolic-model artifact covering authentication correspondence and
  long-term-key/session-key secrecy -- it does not overlap with what this
  package tests (concrete bounded-nonce recovery and DNG determinism).
- `cbas_dsh_streamlit_ui_p2_alur_persamaan/` (from `SC_P2`) is an
  **educational** step-by-step UI with toy parameters (q=101); it is not a
  substitute for this artifact and should not be cited as the source of
  Table II or Section VIII-A's numbers.
