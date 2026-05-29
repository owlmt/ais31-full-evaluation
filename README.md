# Comprehensive AIS 31-aligned Self-Assessment (v3.0) — with Supply-Chain Threat-Model Disclosure for PQC

This repository contains a **spec-aligned self-assessment** of two random
number generator streams against BSI AIS 31 v3.0 (10 September 2024). It is
**not a full AIS 31 evaluation** — formal evaluation is performed by
accredited ITSEFs under BSI oversight. This document covers **the major
applicable elements for this software-stream self-assessment**:

1. **Formal 9-tuple description** of each stream (spec §3.1, par. 1375)
2. **Stochastic model** (spec §4.5 / §4.5.1, pars. 781ff.)
3. **Entropy assessment** (spec §4.3, DRG.2.4 / NTG.1.4–1.5)
4. **Black-box statistical battery** — the full Tirn suite, four tests
   (spec §4.6.4, pars. 908, 911–914)
5. **Operational tests** (online / total-failure / start-up) — applicability
   findings recorded explicitly per stream class
6. **Functionality-class evaluation:**
   - DRG.2 / DRG.3 / DRG.4 design checklist with full spec numbering
   - **NTG.1 evaluation** for the Linux RNG (the applicable class for an
     NPTRNG, per the BSI Linux RNG study)
7. **Predictability reproduction** (`predict_streamB.py`)
8. **Threat-model disclosure** for supply-chain RNG compromise in PQC
   libraries (`THREAT_MODEL.md`)

The two streams under self-assessment:

- **Stream A** — Linux `/dev/urandom` (an NPTRNG, evaluated under **NTG.1**
  with DRG.3 supporting via NTG.1.3)
- **Stream B** — AES-256-CTR with a **PUBLIC, PRINTED key**: structurally a
  NIST SP 800-90A AES-CTR-DRBG, with seed entropy = 0 bits. Evaluated under
  **DRG.2 / DRG.3 / DRG.4** to demonstrate where the framework catches the
  construction

## The headline result

| AIS 31 v3.0 Tirn battery | Stream A | Stream B |
|---|---|---|
| TIRN(1) monobit (par. 911) | PASS | PASS |
| TIRN(2) poker χ² (par. 912) | PASS | PASS |
| TIRN(3) MultiMMC predictor (par. 913) | PASS (H_min ≈ 0.996) | PASS (H_min ≈ 0.999) |
| TIRN(4) LZ78Y predictor (par. 914) | PASS (H_min ≈ 0.996) | PASS (H_min ≈ 0.994) |
| **Tirn verdict** | **PASS** | **PASS** |

| Functionality class | Stream A | Stream B |
|---|---|---|
| DRG.2 | PASS | **FAIL** |
| DRG.3 | PASS | **FAIL** |
| DRG.4 | **N/A or not claimed** (Linux is NPTRNG; evaluated under NTG.1) | **FAIL** |
| NTG.1 | **conditional / self-assessment PASS** (dependent on Linux RNG assumptions and platform evidence) | N/A (not an NPTRNG) |

$ python3 predict_streamB.py
Stream B  -- reproduced from public KEY+NONCE: True
Stream A  -- same prediction matches (expected False): False
The Tirn battery — including the spec's two predictor-based tests
specifically designed to catch generators with learnable structure — does
not detect Stream B's predictability. The functionality-class design
checklist catches it at **six different requirements simultaneously**
(DRG.2.1, DRG.2.3, DRG.2.4, DRG.2.8, DRG.3.7, DRG.3.9). Spec par. 906 itself
states the Tirn suite is necessary-but-not-sufficient: *"if an RNG passes
the Tirn black box test suite, then this alone does not warrant a meaningful
statement about the quality of its random numbers."*

## Why this matters now: PQC supply-chain threat model

The post-quantum cryptography migration (FIPS 203/204/205, NIST PQC) is
moving from standardization to mass deployment. The build pipelines of
OpenSSL, AWS-LC, wolfSSL, Bouncy Castle, BoringSSL, NSS are about to ship
PQC code to billions of endpoints.

A supply-chain compromise (xz-utils, SolarWinds class) targeting one of
these libraries could replace the RNG callback with a predictable
construction structurally identical to Stream B. The full threat model,
ML-KEM impact path, and three concrete questions for evaluator-side process
are documented in `THREAT_MODEL.md`. This work is a defensive companion to
a separate paper (currently in peer review) on the recoverability of ML-KEM
encapsulation coin `m` from compromised RNG paths.

## Files

| File | Purpose |
|---|---|
| `ais31_full_eval.py` | Generates the comprehensive `results/evaluation_report.md` covering the major self-assessment elements |
| `ais31_tirn.py` | Spec-aligned implementation of the AIS 31 v3.0 Tirn battery (T1 monobit, T2 poker, T3 MultiMMC, T4 LZ78Y); see pars. 894, 896, 898–900, 901–903, 908, 911–914 |
| `generate_streams.py` | Produces Stream A (`/dev/urandom`) and Stream B (AES-256-CTR with printed key) |
| `predict_streamB.py` | Reproduces Stream B byte-for-byte from KEY+NONCE |
| `THREAT_MODEL.md` | Supply-chain RNG-compromise threat model for PQC deployment; ML-KEM impact path; three questions for evaluator practice |
| `results/evaluation_report.md` | The unified spec-aligned self-assessment |
| `results/tirn_streamA.txt` | Per-test Tirn results for Stream A |
| `results/tirn_streamB.txt` | Per-test Tirn results for Stream B |
| `results/predictor_proof.txt` | Predictor success/failure on both streams |

## Reproduce

```bash
pip install pycryptodome
python3 generate_streams.py
python3 ais31_tirn.py streamA_real.bin > results/tirn_streamA.txt
python3 ais31_tirn.py streamB_predictable.bin > results/tirn_streamB.txt
python3 predict_streamB.py > results/predictor_proof.txt
python3 ais31_full_eval.py > results/evaluation_report.md
```

The Tirn battery takes ~1 minute per stream. Total reproduction time ~2
minutes.

## What this is — and is not

**What it is:** a comprehensive AIS 31-aligned self-assessment, structured
as an evaluator's worksheet, aligned with the v3.0 spec's normative
requirements and numbering. Every requirement is cited to its spec
paragraph. Honest N/A verdicts are recorded where the spec excludes the
construction (DRG.4 for an NPTRNG; PTG.2 operational tests for
non-PTRNGs; CTR_DRBG conformity analysis per par. 56).

**What it is not:** a BSI certification. Not a full AIS 31 evaluation.
Formal AIS 20/31 certification is performed by accredited ITSEFs (TÜV-IT,
atsec, SRC, T-Systems) under BSI oversight, costs €50k–€200k, takes 6–18
months, and results in a Common Criteria certificate signed by BSI. No
GitHub repository can substitute for that process. This repository's
purpose is to serve as the technical basis such an evaluation might build
on.

## References

- BSI, *A proposal for: Functionality classes for random number generators*,
  Version 3.0, 10 September 2024
- BSI, *Documentation and Analysis of the Linux Random Number Generator*
- NIST SP 800-90A Rev. 1 (CTR_DRBG construction used as Stream B)
- NIST SP 800-90B (origin of the MultiMMC and LZ78Y predictor tests)
- Håstad, Impagliazzo, Levin, Luby, *A Pseudorandom Generator from any
  One-way Function*, SIAM J. Computing 28(4), 1999

## License

MIT — see `LICENSE`.
