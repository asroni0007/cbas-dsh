# CBAS-DSH: Hardening Pairing-Free Certificate-Based Aggregate Signatures for VANETs against Transcript Leakage

Supplementary artifact for the paper
**"Hardening Pairing-Free Certificate-Based Aggregate Signatures for VANETs against Transcript Leakage"** (ICITCOM 2026, Paper ID 1571300194).

This repository lets anyone independently reproduce every experimental and formal-verification claim in the paper. It is organised around a deliberate **tool-competence split**: each claim is checked with the tool that can actually witness it.

| Claim in the paper | Tool | Where in this repo |
|---|---|---|
| Repeated-query leakage recovers the signer's key on the baselines, but not on CBAS-DSH (Section VIII-A) | Runnable arithmetic experiment (concrete NIST P-256 field arithmetic) | [`arithmetic_artifact/`](arithmetic_artifact/) |
| Cost ordering pairing ≫ scalar-mult ≫ point-add (Table II) | Operation-level benchmark | [`arithmetic_artifact/`](arithmetic_artifact/) |
| Secrecy of long-term keys + session key, and authentication correspondence, for both Qiao and CBAS-DSH (Table III) | ProVerif (symbolic Dolev–Yao model) | [`proverif_model/`](proverif_model/) |

**Why two tools rather than one?** The repeated-query leakage is a *discrete-logarithm field-arithmetic* property (it comes from subtracting two signature scalars, Eq. 2 in the paper). A symbolic model checker such as ProVerif reasons over abstract terms and does not model that arithmetic, so it cannot witness this leakage either way. Conversely, ProVerif is the right tool for secrecy and authentication correspondence, which the arithmetic script does not attempt. Assigning each claim to the competent tool is a methodological choice, not a gap — see Section VIII-B and Section IX of the paper.

---

## Repository layout

```
cbas-dsh/
├── arithmetic_artifact/     # pure-Python; reproduces Section VIII-A + Table II
│   ├── p256_ops.py                  # from-scratch NIST P-256 group arithmetic
│   ├── cbas_template.py             # linear signer-side template + CBAS-DSH
│   ├── bounded_nonce_experiment.py  # Section VIII-A main experiment
│   ├── pairing_and_modarith.py      # pairing / modular-arithmetic benchmarks
│   ├── run_all_benchmarks.py        # one-command entry point
│   ├── test_correctness.py          # independent correctness self-tests
│   ├── requirements.txt
│   └── README.md                    # detailed scope + honesty notes
├── proverif_model/          # symbolic verification; reproduces Table III
│   ├── cbas_qiao_dsh.pv              # the ProVerif model (12 queries)
│   └── proverif_run_log.txt          # reference run log (all 12 = true)
└── figure/
    └── fig1_repeated_query_dsh.png  # Fig. 1 source image
```

---

## Quick start

### 1. Arithmetic experiment (Section VIII-A) — ~30 s, Python only

Requires Python 3.8+.

```bash
cd arithmetic_artifact
python3 -m venv .venv          # recommended: isolates dependencies
source .venv/bin/activate      # Windows: .venv\Scripts\activate
pip install -r requirements.txt

python3 test_correctness.py         # ~1 s  — sanity checks (should all PASS)
python3 bounded_nonce_experiment.py # ~30 s — the Section VIII-A result
```

Expected output (success rates should always read 100%; timings vary by machine):

```
[vulnerable/Verma_et_al_template] key recovered in 20/20 trials (100.0%) ...
[vulnerable/Zhu_et_al_template]   key recovered in 20/20 trials (100.0%) ...
[vulnerable/Qiao_et_al_template]  key recovered in 20/20 trials (100.0%) ...
[CBAS-DSH] repeated same-context query produced an IDENTICAL transcript
           (U1=U2, delta1=delta2) in 20/20 trials (100.0%)
```

This reproduces the paper's sentence: *"the reduced search returned the long-term key in every baseline run … CBAS-DSH produced no distinct repeated transcript."*

To also reproduce the Table-II-style benchmark (adds ~1–3 min; pairing rows are slow in pure Python — this is expected, see [`arithmetic_artifact/README.md`](arithmetic_artifact/README.md)):

```bash
python3 run_all_benchmarks.py
```

### 2. ProVerif model (Table III) — needs ProVerif installed

Install ProVerif (macOS: `brew install proverif`; other platforms: https://bblanche.gitlabpages.inria.fr/proverif/), then:

```bash
cd proverif_model
proverif cbas_qiao_dsh.pv | grep RESULT
```

All **12 queries** should print `is true` (4 secrecy + 6 injective correspondence + 2 cross-authentication), matching the reference `proverif_run_log.txt`.

---

## Important notes for reviewers

- **The 100% figures are a correctness claim, not a performance claim** — they are exactly reproducible on any machine. Only the millisecond benchmarks are host-dependent.
- **Table II numbers will not match this repo's raw output**, because the paper's Table II used a native MIRACL Core build whereas this repo uses pure-Python arithmetic (portable, no native library). Only the *relative* cost ordering is meant to transfer. Details in [`arithmetic_artifact/README.md`](arithmetic_artifact/README.md).
- **`p256_ops.py` is written for clarity/reproducibility, not constant-time security** — do not reuse it outside this research artifact.

---

## Citing

If you use this artifact, please cite the paper. (A `CITATION.cff` / archival DOI can be added on acceptance.)

## License

Released under the MIT License — see [`LICENSE`](LICENSE).
