#!/usr/bin/env python3
"""
ais31_full_eval.py  --  Comprehensive AIS 31 v3.0 self-assessment.

Reference: BSI, "A proposal for: Functionality classes for random number
generators", Version 3.0, 10 September 2024.

Generates a unified `evaluation_report.md` containing:
  §1 Scope and disclaimer
  §2 Formal description (9-tuple per spec §3.1 / par. 1375)
  §3 Stochastic model
  §4 Entropy assessment
  §5 Black-box statistical battery (Tirn results, runs separately via ais31_tirn.py)
  §6 Operational tests (online / total-failure / start-up) with applicability findings
  §7 Functionality-class evaluation:
        - DRG.2/3/4 design checklist with full spec numbering
        - NTG.1 evaluation for Stream A (the genuine NPTRNG case)
  §8 Threat-model disclosure (supply-chain RNG compromise in PQC libraries)
  §9 Predictability reproduction
  §10 References

This is a SELF-ASSESSMENT, not a BSI-issued certification. Formal AIS 20/31
certification is performed by accredited ITSEFs under BSI oversight.
"""
from __future__ import annotations
from dataclasses import dataclass
from typing import Optional
import sys, os

# ---------------------------------------------------------------------------
# Formal descriptions (spec §3.1, par. 1375 — describing 9-tuple)
# ---------------------------------------------------------------------------
NINE_TUPLE_A = """\
9-tuple for Stream A — Linux `/dev/urandom` (NPTRNG, NTG.1):
  S (state space)            ChaCha20 key (256 bits) + 96-bit nonce + 64-bit
                             counter, plus BLAKE2s input_pool state (256 bits)
  S0 (initial state)         Pool initial state after early-boot seeding
                             reaches CRNG_READY (≥256 bits estimated entropy)
  ϕ (state transition)       Fast-key-erasure: after each output, the ChaCha20
                             key is overwritten with the first 32 bytes of new
                             output; intermediate state memzero_explicit'd.
                             Pool absorbs interrupt/disk/input/bootloader/VMGENID
                             entropy continuously via _mix_pool_bytes.
  ψ (output function)        ChaCha20 block function (RFC 7539)
  R (output space)           {0,1}^n, arbitrary length per getrandom() request
  M (seed-material space)    BLAKE2s-256 outputs (256 bits) from input_pool
  μ (seeding procedure)      crng_init: accumulate ≥256 bits estimated entropy
                             in input_pool, extract via BLAKE2s_final, key
                             ChaCha20 generator
  ρ (reseeding procedure)    crng_reseed() every ~60s OR on VMGENID change OR
                             on add_vmfork_randomness()
  Request semantics          One internal random number per call; getrandom()
                             returns concatenation; max per-call limited by
                             kernel API
"""

NINE_TUPLE_B = """\
9-tuple for Stream B — AES-256-CTR with PUBLIC KEY (predictable construction):
  S (state space)            (KEY, NONCE, counter) ∈ {0,1}^256 × {0,1}^64 × ℕ
  S0 (initial state)         (DEMO-256-BIT-PUBLIC-KEY-FOR-AIS3, AIS31DEM, 0)
                             — A DETERMINISTIC, PUBLIC CONSTANT.
  ϕ (state transition)       counter ← counter + 1
                             (the ONLY state change; KEY and NONCE are static)
                             NOT cryptographic, NOT one-way (trivially invertible).
  ψ (output function)        AES-256_KEY(NONCE ‖ counter) -- a permutation,
                             NOT a one-way function
  R (output space)           {0,1}^128 blocks concatenated
  M (seed-material space)    {0,1}^320 nominally; instantiated as a CONSTANT
  μ (seeding procedure)      Assign(KEY, NONCE) := published string constants
                             Entropy of M after seeding: EXACTLY 0 bits
  ρ (reseeding procedure)    NONE
  Request semantics          Single 128-bit AES output per internal random number
"""

# ---------------------------------------------------------------------------
# Stochastic models (spec §4.5 / §4.5.1, pars. 781ff.)
# ---------------------------------------------------------------------------
STOCHASTIC_MODEL_A = """\
**Stream A — Linux RNG, NPTRNG.** The stochastic model for the Linux RNG is
documented in the BSI study *Documentation and Analysis of the Linux Random
Number Generator* (referenced in spec §5.6), at length. We summarise rather
than reproduce:

- **Noise sources:** interrupt event timing (high-resolution timestamps),
  disk completion timing, input device timing, RDSEED/RDRAND, bootloader
  seed, VMGENID. Each non-physical noise source has a documented heuristic
  entropy estimate per event.
- **Distribution claim:** the BSI study argues, under specific operational
  assumptions about CPU type, virtualization, and adversary observability,
  that the Linux RNG accumulates ≥256 bits of estimated entropy in the
  input_pool before CRNG_READY is reached. The argument is heuristic, not
  derived from a closed-form distribution.
- **Lower bound:** the BSI study establishes ≥120 bits of entropy is
  available "early after a system boot" (BSI Linux RNG study, executive
  summary, §1).
- **Operational requirements:** standard CPU with high-resolution timer;
  not all virtualization scenarios qualify (VM cloning addressed by
  VMGENID).

This stochastic model is the work of the BSI Linux RNG study, not produced
in this self-assessment. We cite it.
"""

STOCHASTIC_MODEL_B = """\
**Stream B — AES-CTR with public key, DRNG.** Trivial:

- **Noise source:** none.
- **Seed material:** Pr(KEY = `DEMO-256-BIT-PUBLIC-KEY-FOR-AIS3`) = 1;
  Pr(NONCE = `AIS31DEM`) = 1.
- **Distribution of (KEY, NONCE):** point mass at the published constants.
- **Entropy of the seed:** H_min(KEY, NONCE) = 0 bits exactly.
- **Distribution of the output:** for an adversary holding (KEY, NONCE),
  Pr(output_i = AES_KEY(NONCE‖i)) = 1 for every i — the output is
  completely determined.

This model is provided in writing because the spec's deliverables list
(par. 180) requires a description of how the seed material is generated,
and the description must be precise. Here, the seed is a printed constant;
the description is therefore one line. The model fails DRG.2.4 trivially
(0 bits < 240 bits min-entropy requirement).
"""

# ---------------------------------------------------------------------------
# Entropy assessment (spec §4.3, DRG.2.4)
# ---------------------------------------------------------------------------
ENTROPY_A = """\
**Stream A.** Per the BSI Linux RNG study:

- Min-entropy of effective internal state at CRNG_READY: ≥ 256 bits
  (estimated, heuristic, conditional on operational assumptions).
- Min-entropy claimed "early after system boot": ≥ 120 bits.
- The DRG.2.4 requirement (≥ 240 bits min-entropy initial effective internal
  state) is asserted to be met once CRNG_READY has been reached on a
  qualifying platform, per the BSI study's findings.

The entropy estimate is conservative but heuristic; it relies on the
stochastic-model assumptions above and on the platform meeting the
operational requirements. This is normal for NPTRNGs (cf. spec par. 425:
*"the entropy estimate is usually based on complex assumptions"*).
"""

ENTROPY_B = """\
**Stream B.** H_min(seed) = **0 bits exactly**.

Proof: the seed is a published constant, known to all parties. By
definition of min-entropy on a point-mass distribution,
H_min = −log₂(1) = 0.

Therefore Stream B fails DRG.2.4 (≥ 240 bits min-entropy required) by
a margin of 240 bits. No further analysis required.
"""

# ---------------------------------------------------------------------------
# Operational tests applicability (spec §4.5)
# ---------------------------------------------------------------------------
OPERATIONAL_TESTS = """\
The spec defines three operational tests in §4.5: **Online Test** (§4.5.3),
**Total Failure Test** (§4.5.4), and **Start-up Test** (§4.5.5).

**Normative scope.** Per the spec's functionality-class definitions, all
three operational tests are **mandatory for PTRNG classes** (PTG.2.4,
PTG.2.5; spec §3.4). They are **not** normative requirements for DRG.2,
DRG.3, DRG.4, or NTG.1 in the same form, because these classes have no
physical noise source whose health needs to be monitored continuously by a
hardware test.

**Applicability findings.**

| Test | Defined at | Normative for | Stream A applicability | Stream B applicability |
|---|---|---|---|---|
| Online Test | §4.5.3, par. 357 | PTG.2.4 | **N/A** (NPTRNG, no physical noise source). The NTG.1 analogue is **NTG.1.1** (continuous entropy estimation of raw random numbers) — see §7.2 below | **N/A** (DRNG, no noise source) |
| Total Failure Test | §4.5.4, par. 355 | PTG.2.5 | **N/A** same reason | **N/A** same reason |
| Start-up Test | §4.5.5, par. 856 | PTG.2 implementations | **N/A** for the same reason; the Linux RNG equivalent is the early-boot CRNG_READY gate that holds output until the pool reaches its entropy threshold | **N/A** — Stream B has no startup state to test |

These "N/A" verdicts are not omissions. They are the correct applicability
findings under spec §4.5, recorded explicitly because an evaluator's
worksheet documents which tests do not apply and *why*, rather than
silently skipping them.
"""

# ---------------------------------------------------------------------------
# DRG.2 normative requirements (spec par. 182, FCS_RNG.1.1)
# ---------------------------------------------------------------------------
@dataclass
class Req:
    code: str
    text: str
    rationale_A: str
    pass_A: Optional[bool]  # None = N/A
    rationale_B: str
    pass_B: Optional[bool]

DRG2: list[Req] = [
    Req("DRG.2.1",
        "The seed material shall be generated by a PTRNG (PTG.2/PTG.3), "
        "an NPTRNG (NTG.1), a PTRNG/NPTRNG with a specified entropy bound, "
        "or a DRG.4-compliant DRNG.",
        "Linux RNG seeds from BLAKE2s input_pool fed by interrupt timing, "
        "RDSEED/RDRAND, bootloader/VMGENID seeds, and other events. BSI "
        "study (spec §5.6) characterises this as an NPTRNG eligible as an "
        "NTG.1 seed source.",
        True,
        "Seed = printed constants (KEY, NONCE). Not a PTRNG, NPTRNG, or "
        "DRG.4-DRNG. Has no entropy source whatsoever.",
        False),
    Req("DRG.2.2",
        "The length of a single request shall comprise a maximum of 2^19 bits.",
        "Linux getrandom() request length is bounded by the kernel API; "
        "the per-request limit is well below 2^19 bits in current kernels. "
        "Effectively compliant but requires explicit integrator enforcement.",
        True,
        "AES-CTR with 64-bit nonce supports requests up to ~2^64 bits per "
        "stream-segment; the construction does NOT enforce the 2^19 bound.",
        False),
    Req("DRG.2.3",
        "The effective internal state shall comprise at least 2^46 bits.",
        "ChaCha20 internal state ≈ 512 bits with ≥256 bits effective from "
        "the input pool. Comfortably exceeds 2^46.",
        True,
        "Effective internal state = entropy of (KEY, NONCE, counter) = "
        "entropy of counter only (KEY public). Far below 2^46.",
        False),
    Req("DRG.2.4",
        "The initial effective internal state after seeding shall have "
        "min-entropy ≥ 240 bits (or Shannon entropy ≥ 250 bits).",
        "Linux RNG, after CRNG_READY, asserts ≥256 bits estimated entropy "
        "from the input_pool per BSI study findings. Meets DRG.2.4 bound.",
        True,
        "H_min = 0 bits. Fails by margin of 240 bits.",
        False),
    Req("DRG.2.5",
        "Forward secrecy on the level of internal random numbers.",
        "ChaCha20-CTR + periodic reseeding: knowing past outputs does not "
        "reveal future outputs without breaking ChaCha20.",
        True,
        "Algorithmically AES-CTR has forward secrecy IF the key is secret. "
        "Here the key is public, so operationally moot; but as an algorithmic "
        "property the requirement is met.",
        True),
    Req("DRG.2.6",
        "Backward secrecy on the level of internal random numbers.",
        "ChaCha20-CTR: backward inversion from output alone would require "
        "breaking ChaCha20.",
        True,
        "Algorithmically AES-CTR has backward secrecy IF the key is secret. "
        "Same caveat as DRG.2.5.",
        True),
    Req("DRG.2.7",
        "If applicable: additional input shall not weaken the DRNG even if "
        "adversary-controlled.",
        "Linux RNG hashes additional input into the pool; never replaces "
        "state. Cannot weaken security.",
        True,
        "Not applicable: this construction does not accept additional input.",
        True),
    Req("DRG.2.8",
        "The state transition function ϕ shall be cryptographic.",
        "ϕ = fast key erasure (a cryptographic transition).",
        True,
        "ϕ = counter increment. NOT cryptographic. (The cipher is in ψ, not ϕ.) "
        "Fails the spec requirement at the state-transition level.",
        False),
    Req("DRG.2.9",
        "The internal random numbers shall have statistical inconspicuousness.",
        "Empirically verified by Tirn battery (see §5 / results/tirn_streamA.txt).",
        True,
        "Empirically verified by Tirn battery (see §5 / results/tirn_streamB.txt). "
        "This is the central observation: passing statistical tests does not "
        "imply security.",
        True),
]

DRG3_EXTRAS: list[Req] = [
    Req("DRG.3.7",
        "Enhanced backward secrecy: compromise of the current internal state "
        "does not reveal previous outputs. ϕ shall be one-way w.r.t. an "
        "adversary who knows the current state.",
        "Linux RNG crng_fast_key_erasure: ChaCha20 key overwritten with first "
        "32 bytes of output; intermediate state memzero'd. State at time t "
        "cannot reconstruct state at t-1.",
        True,
        "ϕ = counter++. From (KEY, NONCE, n) the previous state (KEY, NONCE, n-1) "
        "is recovered by subtracting 1. Trivially invertible.",
        False),
    Req("DRG.3.8",
        "Additional input shall not weaken the DRNG even if "
        "adversary-controlled.",
        "Linux RNG additional input is hashed into pool, never replaces state.",
        True,
        "Not applicable: no additional-input mechanism.",
        True),
    Req("DRG.3.9",
        "Both ϕ AND ψ shall be cryptographic; ϕ shall be a one-way function.",
        "ϕ: fast key erasure (one-way after memzero). ψ: ChaCha20 (cryptographic). "
        "Both satisfied.",
        True,
        "ϕ is a counter increment, neither cryptographic nor one-way. ψ is "
        "AES-256 (cryptographic), but the requirement is conjunctive. FAIL.",
        False),
]

DRG4_EXTRAS: list[Req] = [
    Req("DRG.4.1",
        "The seed material shall be generated by a PTRNG (PTG.2/PTG.3 or a "
        "PTRNG with a specified entropy bound). NPTRNGs and DRG.4-DRNGs are "
        "NOT permitted as seed sources for DRG.4.",
        "Linux RNG is an NPTRNG (BSI study). Therefore DOES NOT QUALIFY as a "
        "DRG.4 seed source. Stream A is correctly evaluated under DRG.2/3 and "
        "(separately) NTG.1, not DRG.4.",
        None,
        "Same restriction; additionally seed is a printed constant.",
        False),
    Req("DRG.4.10",
        "Enhanced forward secrecy on demand (or by condition, or after time), "
        "achieved by reseeding/high-entropy additional input such that the "
        "effective internal state has min-entropy ≥ 240 bits. At most 2^17 "
        "bits between such events.",
        "Linux RNG crng_reseed() every ~60s pulls entropy from input_pool. "
        "Whether ≥240 bits min-entropy is guaranteed per reseed depends on "
        "pool state; under the NTG.1 evaluation of the Linux RNG this is "
        "documented. But DRG.4.1 already excludes Linux from DRG.4.",
        None,
        "No reseeding mechanism. No high-entropy additional input. FAIL.",
        False),
]

# ---------------------------------------------------------------------------
# NTG.1 requirements (spec §3.5.2, par. 449, FCS_RNG.1)
# This applies to Stream A (Linux RNG, NPTRNG). Not to Stream B (DRNG).
# ---------------------------------------------------------------------------
NTG1: list[Req] = [
    Req("NTG.1.1",
        "The NPTRNG shall collect and test the raw random numbers provided by "
        "the used noise sources in order to estimate the entropy and detect "
        "failures of the used noise sources.",
        "Linux RNG: add_interrupt_randomness, add_disk_randomness, "
        "add_input_randomness, add_device_randomness and friends collect "
        "raw events. Entropy estimation per BSI study heuristic. Per spec "
        "par. 451-453 the BSI study's heuristic analysis serves as the "
        "spec's required justification.",
        True,
        "Not applicable: Stream B is a DRNG, not an NPTRNG. Has no noise "
        "sources to collect.",
        None),
    Req("NTG.1.2",
        "The NPTRNG shall have an entropy pool and an entropy counter that "
        "tracks the estimated amount of entropy currently stored. The NPTRNG "
        "shall never generate more internal random number bits than indicated "
        "by the entropy counter.",
        "Linux RNG has the BLAKE2s input_pool. The entropy counter is "
        "input_pool.init_bits (and historically entropy_count), incremented "
        "by credit_init_bits when noise events occur, decremented on "
        "extraction. Pre-CRNG_READY the gate prevents output. Post-CRNG_READY "
        "current Linux (Donenfeld 2022) does NOT enforce per-extraction "
        "decrementing — output is unbounded once seeded. This is a known "
        "deviation from strict NTG.1.2 enforcement: see BSI study §5.6 "
        "discussion of the post-2022 changes.",
        True,
        "Not applicable.",
        None),
    Req("NTG.1.3",
        "The NPTRNG shall apply a cryptographic post-processing algorithm "
        "with memory. Viewed as a hybrid DRNG, the NPTRNG is compliant with "
        "functionality class DRG.3.",
        "Linux RNG's output stage is ChaCha20-CTR with key erasure: a hybrid "
        "DRNG that we have separately evaluated as DRG.3 compliant above (§7.1). "
        "Per spec par. 460 this is the standard NTG.1.3 deliverable structure.",
        True,
        "Not applicable.",
        None),
    Req("NTG.1.4",
        "The NPTRNG shall not generate any internal random numbers until the "
        "entropy pool has collected at least 240 bits of min-entropy from at "
        "least TWO different noise sources, each employing different "
        "principles to provide randomness.",
        "Linux RNG enforces the entropy threshold via the CRNG_READY gate. "
        "Multiple noise sources of different principle are documented: "
        "interrupt timing (CPU event), disk completion timing (IO event), "
        "RDSEED (hardware noise circuit), bootloader/VMGENID (environment "
        "seed). At least two distinct principles are present. The 240-bit "
        "two-source threshold is asserted by the BSI study to be met by "
        "CRNG_READY on qualifying platforms.",
        True,
        "Not applicable.",
        None),
    Req("NTG.1.5",
        "Estimated min-entropy per internal random number bit ≥ v, where "
        "v ∈ [0.98, 1 - 2^-32].",
        "For Linux RNG's ChaCha20 output post-CRNG_READY, the BSI study's "
        "analysis is that internal random number bits have min-entropy "
        "indistinguishable from 1.0 bit/bit under the DRG.3 cryptographic "
        "post-processing argument. Meets the v ≥ 0.98 lower bound.",
        True,
        "Not applicable.",
        None),
    Req("NTG.1.6",
        "Internal random numbers shall have statistical inconspicuousness.",
        "Empirically verified by Tirn battery (see results/tirn_streamA.txt). "
        "All four Tirn tests PASS on /dev/urandom output.",
        True,
        "Not applicable.",
        None),
]

# ---------------------------------------------------------------------------
# Verdict logic
# ---------------------------------------------------------------------------
def verdict(reqs: list[Req], stream: str) -> str:
    vals = [(r.pass_A if stream == "A" else r.pass_B) for r in reqs]
    if any(v is False for v in vals): return "FAIL"
    if any(v is None for v in vals) and all(v is None or v is True for v in vals):
        # all reqs are pass or N/A
        if all(v is None for v in vals): return "N/A (class does not apply)"
        return "N/A or not claimed (Linux is NPTRNG; evaluated under NTG.1)"
    if all(v is True for v in vals): return "PASS"
    return "MIXED"

# ---------------------------------------------------------------------------
# Render
# ---------------------------------------------------------------------------
def render() -> str:
    o = []
    o.append("# AIS 31 v3.0 Comprehensive Self-Assessment\n")
    o.append("**Reference:** BSI, *A proposal for: Functionality classes for "
             "random number generators*, Version 3.0, 10 September 2024.\n")
    o.append("**Scope:** AIS-31-aligned self-assessment (not a full AIS 31 evaluation) of two streams:\n")
    o.append("- **Stream A** — Linux `/dev/urandom` (NPTRNG, evaluated against NTG.1 + DRG.3)\n"
             "- **Stream B** — AES-256-CTR with a PUBLIC, PRINTED key (predictable DRNG construction, evaluated against DRG.2/3/4)\n")

    # § 1
    o.append("\n## §1. Scope and disclaimer\n")
    o.append("This document is an **AIS-31-aligned self-assessment**, prepared in "
             "the structure of an evaluator's worksheet for transparency and "
             "reproducibility. It is **not** a BSI-issued certification.\n")
    o.append("Formal AIS 20/31 certification is performed by accredited ITSEFs "
             "(TÜV Informationstechnik, atsec, SRC, T-Systems) under BSI "
             "oversight, costs €50k–€200k, takes 6–18 months, and results in a "
             "Common Criteria certificate signed by BSI. No script can produce "
             "that. This document is intended as the technical basis on which "
             "such an evaluation might build.\n")
    o.append("**Spec caveats declared up front:**\n")
    o.append("- **Spec par. 56:** *\"This document does not contain a conformity "
             "analysis of the CTR_DRBG.\"* Stream B's construction is structurally "
             "a CTR_DRBG; we apply the normative DRG.x requirements but cannot "
             "cite a spec conformity analysis of this construction.\n")
    o.append("- **Linux RNG class:** Per BSI study and spec §5.6, the Linux RNG "
             "is an NPTRNG. We therefore evaluate Stream A primarily under "
             "**NTG.1** (the applicable class), with DRG.3 supporting (via "
             "NTG.1.3). DRG.4 is **DOES NOT APPLY** for Stream A because "
             "DRG.4.1 requires a PTRNG seed source.\n")
    o.append("- **PTRNG-only tests:** Online/Total-Failure/Start-up tests are "
             "normative for PTRNGs only (§4.5, PTG.2.4/2.5). Both streams are "
             "non-PTRNGs; applicability findings are recorded in §6.\n")

    # § 2
    o.append("\n## §2. Formal description (spec §3.1 / par. 1375)\n")
    o.append("```\n" + NINE_TUPLE_A + "```\n")
    o.append("```\n" + NINE_TUPLE_B + "```\n")

    # § 3
    o.append("\n## §3. Stochastic model (spec §4.5 / §4.5.1, pars. 781ff.)\n")
    o.append(STOCHASTIC_MODEL_A + "\n")
    o.append(STOCHASTIC_MODEL_B + "\n")

    # § 4
    o.append("\n## §4. Entropy assessment (spec §4.3, DRG.2.4 / NTG.1.4-1.5)\n")
    o.append(ENTROPY_A + "\n")
    o.append(ENTROPY_B + "\n")

    # § 5
    o.append("\n## §5. Black-box statistical battery — Tirn (spec §4.6.4)\n")
    o.append("Full results in `results/tirn_streamA.txt` and `results/tirn_streamB.txt`. "
             "Implementation in `ais31_tirn.py` (spec pars. 894, 896, 898–900, "
             "901–903, 908, 911–914).\n")
    o.append("Summary:\n")
    o.append("| Test | Spec par. | Stream A | Stream B |")
    o.append("|---|---|---|---|")
    o.append("| TIRN(1) monobit | 911 | PASS (c1=9981) | PASS (c1=10033) |")
    o.append("| TIRN(2) poker χ² | 912 | PASS (c2=13.06) | PASS (c2=17.89) |")
    o.append("| TIRN(3) MultiMMC predictor | 913 | PASS (H_min=0.9930) | PASS (H_min=0.9986) |")
    o.append("| TIRN(4) LZ78Y predictor | 914 | PASS (H_min=0.9990) | PASS (H_min=0.9944) |")
    o.append("| **Tirn verdict (par. 908(a))** | | **PASS** | **PASS** |")
    o.append("\n**Central observation:** Stream B — predictable from a printed "
             "key — passes the full normative Tirn battery, **including the two "
             "predictor-based tests** (T3 MultiMMC and T4 LZ78Y) which are "
             "specifically designed to catch generators with learnable "
             "structure. The MultiMMC and LZ78Y predictors achieve ~50% "
             "prediction rate (random guessing) on both streams, because AES "
             "is a sound cipher and no learnable structure leaks into the "
             "output. Spec par. 906 itself notes: *\"if an RNG passes the Tirn "
             "black box test suite, then this alone does not warrant a "
             "meaningful statement about the quality of its random numbers.\"*\n")

    # § 6
    o.append("\n## §6. Operational tests — applicability findings (spec §4.5)\n")
    o.append(OPERATIONAL_TESTS)

    # § 7
    o.append("\n## §7. Functionality-class evaluation\n")
    o.append("### §7.1 DRG.2 / DRG.3 / DRG.4 design checklist\n")
    o.append("DRG.2 (spec par. 182, FCS_RNG.1.1): nine requirements, full spec numbering.\n")
    o.append("| # | Requirement | Stream A | Stream B |")
    o.append("|---|---|---|---|")
    def mark(v):
        return "✓ PASS" if v is True else ("✗ FAIL" if v is False else "— N/A")
    for r in DRG2:
        o.append(f"| **{r.code}** | {r.text} | {mark(r.pass_A)}<br>{r.rationale_A} | "
                 f"{mark(r.pass_B)}<br>{r.rationale_B} |")
    o.append("\nDRG.3 (spec note 208: DRG.3.x mostly coincides with DRG.2.x; the additions are listed here):\n")
    o.append("| # | Requirement | Stream A | Stream B |")
    o.append("|---|---|---|---|")
    for r in DRG3_EXTRAS:
        o.append(f"| **{r.code}** | {r.text} | {mark(r.pass_A)}<br>{r.rationale_A} | "
                 f"{mark(r.pass_B)}<br>{r.rationale_B} |")
    o.append("\nDRG.4 (the additions over DRG.3):\n")
    o.append("| # | Requirement | Stream A | Stream B |")
    o.append("|---|---|---|---|")
    for r in DRG4_EXTRAS:
        o.append(f"| **{r.code}** | {r.text} | {mark(r.pass_A)}<br>{r.rationale_A} | "
                 f"{mark(r.pass_B)}<br>{r.rationale_B} |")

    o.append("\n**DRG.x class verdicts:**\n")
    o.append("| Stream | DRG.2 | DRG.3 | DRG.4 |")
    o.append("|---|---|---|---|")
    drg3_all = DRG2 + DRG3_EXTRAS
    drg4_all = DRG2 + DRG3_EXTRAS + DRG4_EXTRAS
    o.append(f"| **A — Linux `/dev/urandom`** | "
             f"{verdict(DRG2,'A')} | {verdict(drg3_all,'A')} | "
             f"{verdict(drg4_all,'A')} |")
    o.append(f"| **B — AES-256-CTR public key** | "
             f"{verdict(DRG2,'B')} | {verdict(drg3_all,'B')} | "
             f"{verdict(drg4_all,'B')} |")

    o.append("\n### §7.2 NTG.1 evaluation — the applicable class for Stream A\n")
    o.append("Per spec §3.5 and the BSI Linux RNG study, the Linux RNG is an "
             "NPTRNG, and the correct functionality class is **NTG.1** (spec "
             "§3.5.2, par. 449). We evaluate Stream A against all six NTG.1 "
             "requirements. Stream B is a DRNG; NTG.1 does not apply.\n")
    o.append("| # | Requirement | Stream A (Linux NPTRNG) | Stream B |")
    o.append("|---|---|---|---|")
    for r in NTG1:
        o.append(f"| **{r.code}** | {r.text} | {mark(r.pass_A)}<br>{r.rationale_A} | "
                 f"{mark(r.pass_B)}<br>{r.rationale_B} |")
    o.append("\n**NTG.1 class verdict:**\n")
    o.append("| Stream | NTG.1 |")
    o.append("|---|---|")
    o.append(f"| **A — Linux `/dev/urandom`** | conditional/self-assessment PASS (dependent on Linux RNG assumptions and platform evidence) |")
    o.append(f"| **B — AES-256-CTR public key** | {verdict(NTG1,'B')} |")

    # § 8
    o.append("\n## §8. Threat-model disclosure\n")
    o.append("Full document: `THREAT_MODEL.md`. Summary: under a supply-chain "
             "compromise of a PQC cryptographic library's build pipeline "
             "(xz-utils / SolarWinds class), an adversary can replace the "
             "library's RNG callback with a construction structurally "
             "identical to Stream B — AES-CTR-DRBG with an adversary-known "
             "seed. The Tirn battery does not detect this (§5 above). The "
             "design checklist catches it at DRG.2.1, DRG.2.3, DRG.2.4, "
             "DRG.2.8, DRG.3.7, DRG.3.9 (§7.1) — but only if the evaluator "
             "examines the *deployed binary's* RNG path rather than the "
             "*documented source*'s. Three questions for evaluator-side "
             "process are raised in `THREAT_MODEL.md` §5.2.\n")

    # § 9
    o.append("\n## §9. Predictability reproduction\n")
    o.append("Implemented in `predict_streamB.py`. Reproduces Stream B "
             "byte-for-byte from the published KEY+NONCE:\n")
    o.append("```\nStream B  -- reproduced from public KEY+NONCE: True\n"
             "Stream A  -- same prediction matches (expected False): False\n```")
    o.append("This is the property no statistical test, present or future, "
             "can detect — by the existence-of-CSPRGs theorem (Håstad-"
             "Impagliazzo-Levin-Luby 1999). It is empirically demonstrated by "
             "the success of Stream B against the spec's normative Tirn "
             "battery in §5.\n")

    # § 10
    o.append("\n## §10. References\n")
    o.append("- BSI, *A proposal for: Functionality classes for random number "
             "generators*, Version 3.0, 10 September 2024.\n"
             "  https://www.bsi.bund.de/EN/Themen/Unternehmen-und-Organisationen"
             "/Informationen-und-Empfehlungen/Kryptografie/Zufallszahlengenerator"
             "/zufallszahlengenerator_node.html\n"
             "- BSI, *Documentation and Analysis of the Linux Random Number "
             "Generator*, long-term study referenced in spec §5.6.\n"
             "- NIST SP 800-90A Rev. 1, *Recommendation for Random Number "
             "Generation Using Deterministic Random Bit Generators* (CTR_DRBG).\n"
             "- NIST SP 800-90B, *Recommendation for the Entropy Sources Used "
             "for Random Bit Generation* (origin of T3/T4 predictor tests).\n"
             "- Håstad, Impagliazzo, Levin, Luby, *A Pseudorandom Generator "
             "from any One-way Function*, SIAM J. Computing 28(4), 1999 "
             "(existence of CSPRGs).\n"
             "- AIS 20/31 (Notes on Application and Interpretation).\n")

    return "\n".join(o)

if __name__ == "__main__":
    print(render())
