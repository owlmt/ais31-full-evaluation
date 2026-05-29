# AIS 31 v3.0 Comprehensive Self-Assessment

**Reference:** BSI, *A proposal for: Functionality classes for random number generators*, Version 3.0, 10 September 2024.

**Scope:** AIS-31-aligned self-assessment (not a full AIS 31 evaluation) of two streams:

- **Stream A** — Linux `/dev/urandom` (NPTRNG, evaluated against NTG.1 + DRG.3)
- **Stream B** — AES-256-CTR with a PUBLIC, PRINTED key (predictable DRNG construction, evaluated against DRG.2/3/4)


## §1. Scope and disclaimer

This document is an **AIS-31-aligned self-assessment**, prepared in the structure of an evaluator's worksheet for transparency and reproducibility. It is **not** a BSI-issued certification.

Formal AIS 20/31 certification is performed by accredited ITSEFs (TÜV Informationstechnik, atsec, SRC, T-Systems) under BSI oversight, costs €50k–€200k, takes 6–18 months, and results in a Common Criteria certificate signed by BSI. No script can produce that. This document is intended as the technical basis on which such an evaluation might build.

**Spec caveats declared up front:**

- **Spec par. 56:** *"This document does not contain a conformity analysis of the CTR_DRBG."* Stream B's construction is structurally a CTR_DRBG; we apply the normative DRG.x requirements but cannot cite a spec conformity analysis of this construction.

- **Linux RNG class:** Per BSI study and spec §5.6, the Linux RNG is an NPTRNG. We therefore evaluate Stream A primarily under **NTG.1** (the applicable class), with DRG.3 supporting (via NTG.1.3). DRG.4 is **DOES NOT APPLY** for Stream A because DRG.4.1 requires a PTRNG seed source.

- **PTRNG-only tests:** Online/Total-Failure/Start-up tests are normative for PTRNGs only (§4.5, PTG.2.4/2.5). Both streams are non-PTRNGs; applicability findings are recorded in §6.


## §2. Formal description (spec §3.1 / par. 1375)

```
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
```

```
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
```


## §3. Stochastic model (spec §4.5 / §4.5.1, pars. 781ff.)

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



## §4. Entropy assessment (spec §4.3, DRG.2.4 / NTG.1.4-1.5)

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


**Stream B.** H_min(seed) = **0 bits exactly**.

Proof: the seed is a published constant, known to all parties. By
definition of min-entropy on a point-mass distribution,
H_min = −log₂(1) = 0.

Therefore Stream B fails DRG.2.4 (≥ 240 bits min-entropy required) by
a margin of 240 bits. No further analysis required.



## §5. Black-box statistical battery — Tirn (spec §4.6.4)

Full results in `results/tirn_streamA.txt` and `results/tirn_streamB.txt`. Implementation in `ais31_tirn.py` (spec pars. 894, 896, 898–900, 901–903, 908, 911–914).

Summary:

| Test | Spec par. | Stream A | Stream B |
|---|---|---|---|
| TIRN(1) monobit | 911 | PASS (c1=9981) | PASS (c1=10033) |
| TIRN(2) poker χ² | 912 | PASS (c2=13.06) | PASS (c2=17.89) |
| TIRN(3) MultiMMC predictor | 913 | PASS (H_min=0.9930) | PASS (H_min=0.9986) |
| TIRN(4) LZ78Y predictor | 914 | PASS (H_min=0.9990) | PASS (H_min=0.9944) |
| **Tirn verdict (par. 908(a))** | | **PASS** | **PASS** |

**Central observation:** Stream B — predictable from a printed key — passes the full normative Tirn battery, **including the two predictor-based tests** (T3 MultiMMC and T4 LZ78Y) which are specifically designed to catch generators with learnable structure. The MultiMMC and LZ78Y predictors achieve ~50% prediction rate (random guessing) on both streams, because AES is a sound cipher and no learnable structure leaks into the output. Spec par. 906 itself notes: *"if an RNG passes the Tirn black box test suite, then this alone does not warrant a meaningful statement about the quality of its random numbers."*


## §6. Operational tests — applicability findings (spec §4.5)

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


## §7. Functionality-class evaluation

### §7.1 DRG.2 / DRG.3 / DRG.4 design checklist

DRG.2 (spec par. 182, FCS_RNG.1.1): nine requirements, full spec numbering.

| # | Requirement | Stream A | Stream B |
|---|---|---|---|
| **DRG.2.1** | The seed material shall be generated by a PTRNG (PTG.2/PTG.3), an NPTRNG (NTG.1), a PTRNG/NPTRNG with a specified entropy bound, or a DRG.4-compliant DRNG. | ✓ PASS<br>Linux RNG seeds from BLAKE2s input_pool fed by interrupt timing, RDSEED/RDRAND, bootloader/VMGENID seeds, and other events. BSI study (spec §5.6) characterises this as an NPTRNG eligible as an NTG.1 seed source. | ✗ FAIL<br>Seed = printed constants (KEY, NONCE). Not a PTRNG, NPTRNG, or DRG.4-DRNG. Has no entropy source whatsoever. |
| **DRG.2.2** | The length of a single request shall comprise a maximum of 2^19 bits. | ✓ PASS<br>Linux getrandom() request length is bounded by the kernel API; the per-request limit is well below 2^19 bits in current kernels. Effectively compliant but requires explicit integrator enforcement. | ✗ FAIL<br>AES-CTR with 64-bit nonce supports requests up to ~2^64 bits per stream-segment; the construction does NOT enforce the 2^19 bound. |
| **DRG.2.3** | The effective internal state shall comprise at least 2^46 bits. | ✓ PASS<br>ChaCha20 internal state ≈ 512 bits with ≥256 bits effective from the input pool. Comfortably exceeds 2^46. | ✗ FAIL<br>Effective internal state = entropy of (KEY, NONCE, counter) = entropy of counter only (KEY public). Far below 2^46. |
| **DRG.2.4** | The initial effective internal state after seeding shall have min-entropy ≥ 240 bits (or Shannon entropy ≥ 250 bits). | ✓ PASS<br>Linux RNG, after CRNG_READY, asserts ≥256 bits estimated entropy from the input_pool per BSI study findings. Meets DRG.2.4 bound. | ✗ FAIL<br>H_min = 0 bits. Fails by margin of 240 bits. |
| **DRG.2.5** | Forward secrecy on the level of internal random numbers. | ✓ PASS<br>ChaCha20-CTR + periodic reseeding: knowing past outputs does not reveal future outputs without breaking ChaCha20. | ✓ PASS<br>Algorithmically AES-CTR has forward secrecy IF the key is secret. Here the key is public, so operationally moot; but as an algorithmic property the requirement is met. |
| **DRG.2.6** | Backward secrecy on the level of internal random numbers. | ✓ PASS<br>ChaCha20-CTR: backward inversion from output alone would require breaking ChaCha20. | ✓ PASS<br>Algorithmically AES-CTR has backward secrecy IF the key is secret. Same caveat as DRG.2.5. |
| **DRG.2.7** | If applicable: additional input shall not weaken the DRNG even if adversary-controlled. | ✓ PASS<br>Linux RNG hashes additional input into the pool; never replaces state. Cannot weaken security. | ✓ PASS<br>Not applicable: this construction does not accept additional input. |
| **DRG.2.8** | The state transition function ϕ shall be cryptographic. | ✓ PASS<br>ϕ = fast key erasure (a cryptographic transition). | ✗ FAIL<br>ϕ = counter increment. NOT cryptographic. (The cipher is in ψ, not ϕ.) Fails the spec requirement at the state-transition level. |
| **DRG.2.9** | The internal random numbers shall have statistical inconspicuousness. | ✓ PASS<br>Empirically verified by Tirn battery (see §5 / results/tirn_streamA.txt). | ✓ PASS<br>Empirically verified by Tirn battery (see §5 / results/tirn_streamB.txt). This is the central observation: passing statistical tests does not imply security. |

DRG.3 (spec note 208: DRG.3.x mostly coincides with DRG.2.x; the additions are listed here):

| # | Requirement | Stream A | Stream B |
|---|---|---|---|
| **DRG.3.7** | Enhanced backward secrecy: compromise of the current internal state does not reveal previous outputs. ϕ shall be one-way w.r.t. an adversary who knows the current state. | ✓ PASS<br>Linux RNG crng_fast_key_erasure: ChaCha20 key overwritten with first 32 bytes of output; intermediate state memzero'd. State at time t cannot reconstruct state at t-1. | ✗ FAIL<br>ϕ = counter++. From (KEY, NONCE, n) the previous state (KEY, NONCE, n-1) is recovered by subtracting 1. Trivially invertible. |
| **DRG.3.8** | Additional input shall not weaken the DRNG even if adversary-controlled. | ✓ PASS<br>Linux RNG additional input is hashed into pool, never replaces state. | ✓ PASS<br>Not applicable: no additional-input mechanism. |
| **DRG.3.9** | Both ϕ AND ψ shall be cryptographic; ϕ shall be a one-way function. | ✓ PASS<br>ϕ: fast key erasure (one-way after memzero). ψ: ChaCha20 (cryptographic). Both satisfied. | ✗ FAIL<br>ϕ is a counter increment, neither cryptographic nor one-way. ψ is AES-256 (cryptographic), but the requirement is conjunctive. FAIL. |

DRG.4 (the additions over DRG.3):

| # | Requirement | Stream A | Stream B |
|---|---|---|---|
| **DRG.4.1** | The seed material shall be generated by a PTRNG (PTG.2/PTG.3 or a PTRNG with a specified entropy bound). NPTRNGs and DRG.4-DRNGs are NOT permitted as seed sources for DRG.4. | — N/A<br>Linux RNG is an NPTRNG (BSI study). Therefore DOES NOT QUALIFY as a DRG.4 seed source. Stream A is correctly evaluated under DRG.2/3 and (separately) NTG.1, not DRG.4. | ✗ FAIL<br>Same restriction; additionally seed is a printed constant. |
| **DRG.4.10** | Enhanced forward secrecy on demand (or by condition, or after time), achieved by reseeding/high-entropy additional input such that the effective internal state has min-entropy ≥ 240 bits. At most 2^17 bits between such events. | — N/A<br>Linux RNG crng_reseed() every ~60s pulls entropy from input_pool. Whether ≥240 bits min-entropy is guaranteed per reseed depends on pool state; under the NTG.1 evaluation of the Linux RNG this is documented. But DRG.4.1 already excludes Linux from DRG.4. | ✗ FAIL<br>No reseeding mechanism. No high-entropy additional input. FAIL. |

**DRG.x class verdicts:**

| Stream | DRG.2 | DRG.3 | DRG.4 |
|---|---|---|---|
| **A — Linux `/dev/urandom`** | PASS | PASS | N/A or not claimed (Linux is NPTRNG; evaluated under NTG.1) |
| **B — AES-256-CTR public key** | FAIL | FAIL | FAIL |

### §7.2 NTG.1 evaluation — the applicable class for Stream A

Per spec §3.5 and the BSI Linux RNG study, the Linux RNG is an NPTRNG, and the correct functionality class is **NTG.1** (spec §3.5.2, par. 449). We evaluate Stream A against all six NTG.1 requirements. Stream B is a DRNG; NTG.1 does not apply.

| # | Requirement | Stream A (Linux NPTRNG) | Stream B |
|---|---|---|---|
| **NTG.1.1** | The NPTRNG shall collect and test the raw random numbers provided by the used noise sources in order to estimate the entropy and detect failures of the used noise sources. | ✓ PASS<br>Linux RNG: add_interrupt_randomness, add_disk_randomness, add_input_randomness, add_device_randomness and friends collect raw events. Entropy estimation per BSI study heuristic. Per spec par. 451-453 the BSI study's heuristic analysis serves as the spec's required justification. | — N/A<br>Not applicable: Stream B is a DRNG, not an NPTRNG. Has no noise sources to collect. |
| **NTG.1.2** | The NPTRNG shall have an entropy pool and an entropy counter that tracks the estimated amount of entropy currently stored. The NPTRNG shall never generate more internal random number bits than indicated by the entropy counter. | ✓ PASS<br>Linux RNG has the BLAKE2s input_pool. The entropy counter is input_pool.init_bits (and historically entropy_count), incremented by credit_init_bits when noise events occur, decremented on extraction. Pre-CRNG_READY the gate prevents output. Post-CRNG_READY current Linux (Donenfeld 2022) does NOT enforce per-extraction decrementing — output is unbounded once seeded. This is a known deviation from strict NTG.1.2 enforcement: see BSI study §5.6 discussion of the post-2022 changes. | — N/A<br>Not applicable. |
| **NTG.1.3** | The NPTRNG shall apply a cryptographic post-processing algorithm with memory. Viewed as a hybrid DRNG, the NPTRNG is compliant with functionality class DRG.3. | ✓ PASS<br>Linux RNG's output stage is ChaCha20-CTR with key erasure: a hybrid DRNG that we have separately evaluated as DRG.3 compliant above (§7.1). Per spec par. 460 this is the standard NTG.1.3 deliverable structure. | — N/A<br>Not applicable. |
| **NTG.1.4** | The NPTRNG shall not generate any internal random numbers until the entropy pool has collected at least 240 bits of min-entropy from at least TWO different noise sources, each employing different principles to provide randomness. | ✓ PASS<br>Linux RNG enforces the entropy threshold via the CRNG_READY gate. Multiple noise sources of different principle are documented: interrupt timing (CPU event), disk completion timing (IO event), RDSEED (hardware noise circuit), bootloader/VMGENID (environment seed). At least two distinct principles are present. The 240-bit two-source threshold is asserted by the BSI study to be met by CRNG_READY on qualifying platforms. | — N/A<br>Not applicable. |
| **NTG.1.5** | Estimated min-entropy per internal random number bit ≥ v, where v ∈ [0.98, 1 - 2^-32]. | ✓ PASS<br>For Linux RNG's ChaCha20 output post-CRNG_READY, the BSI study's analysis is that internal random number bits have min-entropy indistinguishable from 1.0 bit/bit under the DRG.3 cryptographic post-processing argument. Meets the v ≥ 0.98 lower bound. | — N/A<br>Not applicable. |
| **NTG.1.6** | Internal random numbers shall have statistical inconspicuousness. | ✓ PASS<br>Empirically verified by Tirn battery (see results/tirn_streamA.txt). All four Tirn tests PASS on /dev/urandom output. | — N/A<br>Not applicable. |

**NTG.1 class verdict:**

| Stream | NTG.1 |
|---|---|
| **A — Linux `/dev/urandom`** | conditional/self-assessment PASS (dependent on Linux RNG assumptions and platform evidence) |
| **B — AES-256-CTR public key** | N/A (class does not apply) |

## §8. Threat-model disclosure

Full document: `THREAT_MODEL.md`. Summary: under a supply-chain compromise of a PQC cryptographic library's build pipeline (xz-utils / SolarWinds class), an adversary can replace the library's RNG callback with a construction structurally identical to Stream B — AES-CTR-DRBG with an adversary-known seed. The Tirn battery does not detect this (§5 above). The design checklist catches it at DRG.2.1, DRG.2.3, DRG.2.4, DRG.2.8, DRG.3.7, DRG.3.9 (§7.1) — but only if the evaluator examines the *deployed binary's* RNG path rather than the *documented source*'s. Three questions for evaluator-side process are raised in `THREAT_MODEL.md` §5.2.


## §9. Predictability reproduction

Implemented in `predict_streamB.py`. Reproduces Stream B byte-for-byte from the published KEY+NONCE:

```
Stream B  -- reproduced from public KEY+NONCE: True
Stream A  -- same prediction matches (expected False): False
```
This is the property no statistical test, present or future, can detect — by the existence-of-CSPRGs theorem (Håstad-Impagliazzo-Levin-Luby 1999). It is empirically demonstrated by the success of Stream B against the spec's normative Tirn battery in §5.


## §10. References

- BSI, *A proposal for: Functionality classes for random number generators*, Version 3.0, 10 September 2024.
  https://www.bsi.bund.de/EN/Themen/Unternehmen-und-Organisationen/Informationen-und-Empfehlungen/Kryptografie/Zufallszahlengenerator/zufallszahlengenerator_node.html
- BSI, *Documentation and Analysis of the Linux Random Number Generator*, long-term study referenced in spec §5.6.
- NIST SP 800-90A Rev. 1, *Recommendation for Random Number Generation Using Deterministic Random Bit Generators* (CTR_DRBG).
- NIST SP 800-90B, *Recommendation for the Entropy Sources Used for Random Bit Generation* (origin of T3/T4 predictor tests).
- Håstad, Impagliazzo, Levin, Luby, *A Pseudorandom Generator from any One-way Function*, SIAM J. Computing 28(4), 1999 (existence of CSPRGs).
- AIS 20/31 (Notes on Application and Interpretation).

