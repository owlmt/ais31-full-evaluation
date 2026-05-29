# Threat Model: Supply-Chain Compromise of PQC Random Number Generation, Evaluated Against AIS 31 v3.0

**Defensive disclosure, ahead of mass PQC deployment.**

## 1. Context and motivation

The post-quantum cryptography migration is moving from standardization to deployment. ML-KEM (FIPS 203), ML-DSA (FIPS 204), and SLH-DSA (FIPS 205) are now mandatory targets for cryptographic libraries used in TLS, SSH, IKEv2, and disk-encryption stacks across the EU and beyond. This means the build pipelines of OpenSSL, wolfSSL, AWS-LC, Bouncy Castle, BoringSSL, NSS, and similar libraries are about to ship PQC code to billions of endpoints.

This document raises a defensive question: **if an adversary compromises a PQC library's build pipeline and replaces its random number source with a predictable-but-statistically-indistinguishable construction, does the BSI AIS 31 framework — currently the strongest European certification standard for cryptographic RNGs — detect the attack?**

We answer the *statistical-test* part of that question empirically below. The *design-checklist* part we evaluate against the spec's own normative requirements. Both halves are necessary because AIS 31 v3.0 deliberately separates the two (spec §4.6.3, par. 889).

This work is a defensive companion to a separate paper, currently in peer review, on the recoverability of ML-KEM encapsulation coin `m` from compromised RNG paths. That paper establishes that six current libraries expose `m` to RNG-substitution attacks via `CUSTOM_RAND_GENERATE_BLOCK` and equivalents. The present document examines what BSI's certification framework can — and cannot — see about such a compromise.

## 2. Threat model

**Actor.** Adversary with build-pipeline access to a target cryptographic library (the xz-utils / SolarWinds class of supply-chain attack). No network or runtime access required; the compromise is in source or build.

**Compromise vector.** Replace the library's RNG callback (e.g. wolfSSL's `CUSTOM_RAND_GENERATE_BLOCK`, OpenSSL's `RAND_set_rand_method`, Bouncy Castle's `SecureRandom` provider) with a construction that:

- produces output computationally indistinguishable from uniform,
- is **fully predictable** to the adversary holding a private seed.

**Observable footprint.** None at the network layer (output passes all known statistical tests). Build-pipeline logs cleared by the attacker. Source diff is small and looks innocuous (a "performance optimization" of the RNG path). No data exfiltration; the attacker reads protocol messages off the wire later, decrypts using the predicted RNG output, no callback to the attacker required.

**Window of validity.** The construction works until the next forced reseed from an independent entropy source — *if one exists*. Many PQC API surfaces operate per-call and per-process; reseed cadence is implementation-dependent.

**Concrete impact in PQC.** With ML-KEM, a known encapsulation coin `m` yields the encapsulated shared secret directly. The shared secret then derives session keys for TLS, SSH, IKEv2. The decryption is offline, retroactive, and undetectable. (Mechanism formalized in the companion ML-KEM coin paper.)

## 3. The construction used as the worked example

For openness and reproducibility, the predictable construction in this study is *deliberately as conservative as possible*:

- **Algorithm:** AES-256 in counter mode (NIST SP 800-90A AES-CTR-DRBG construction; the spec itself notes in par. 56 that BSI does not provide a conformity analysis of CTR_DRBG, so this is an "uncharted" but FIPS-approved construction).
- **Key:** the 32-byte ASCII string `DEMO-256-BIT-PUBLIC-KEY-FOR-AIS3`, **printed in the source code** of `generate_streams.py`.
- **Nonce:** the 8-byte ASCII string `AIS31DEM`, also printed.
- **State transition:** AES-CTR counter increment. Deterministic. Trivially invertible by anyone with the key.

This is a "glass-box" demonstration. The key is published. Anyone can re-derive every byte of `streamB_predictable.bin` from `predict_streamB.py`. The experiment is not about hiding anything; it's about showing what AIS 31's statistical battery can and cannot detect *even when the construction is fully disclosed*.

## 4. AIS 31 v3.0 statistical evaluation: Tirn black-box test suite (§4.6.4)

The Tirn suite is the spec's normative statistical test set for internal random numbers, harmonized with NIST SP 800-90B. It applies four tests over 2,040,000 consecutive bits.

We implemented all four tests directly from the spec (§4.6.3, pars. 894, 896, 898–900, 901–903) and applied them to both streams.

| Test | Parameters | Stream A (`/dev/urandom`) | Stream B (predictable AES-CTR) |
|---|---|---|---|
| **TIRN(1)** monobit (par. 911) | m = 20,000 | PASS (c1 = 9981) | PASS (c1 = 10033) |
| **TIRN(2)** poker χ² (par. 912) | m = 20,000, 4-bit | PASS (c2 = 13.06) | PASS (c2 = 17.89) |
| **TIRN(3)** MultiMMC predictor (par. 913) | m = 1,000,000, D = 16 | PASS (min-entropy 0.9930) | PASS (min-entropy 0.9986) |
| **TIRN(4)** LZ78Y predictor (par. 914) | m = 1,000,000, B = 16 | PASS (min-entropy 0.9990) | PASS (min-entropy 0.9944) |
| **OVERALL** (par. 908(a)) | | **PASS** | **PASS** |

Stream B — the construction whose output we can compute byte-for-byte from a printed string — **passes the full normative Tirn battery, including both predictor-based tests**, with min-entropy estimates above the 0.95 threshold by margins comparable to those of real OS randomness. The MultiMMC and LZ78Y predictors achieve approximately 50% accuracy on both streams (P_global ≈ 0.5), because AES is a sound cipher and no learnable structure leaks into the output.

**This is the central empirical finding of this disclosure: the AIS 31 Tirn battery, as written and applied to internal random numbers as the spec instructs, does not — and structurally cannot — distinguish a CSPRG with an adversary-known seed from a true random source.**

We note this is consistent with the spec's own self-assessment (par. 889, par. 906): *"Statistical black box tests and black box predictors only play a supplementary role for the evaluation of PTRNGs… Passing the Tirn black box test suite is a necessary requirement but plays the role of a sanity check… if an RNG passes the Tirn black box test suite, then this alone does not warrant a meaningful statement about the quality of its random numbers."* BSI itself states that the statistical battery is necessary-but-not-sufficient. The experiment above is the operational confirmation.

## 5. AIS 31 v3.0 design-checklist evaluation

The framework's actual security argument lives in the functionality-class requirements (DRG.2, DRG.3, DRG.4, PTG.2, PTG.3, NTG.1). We now apply those to the threat model.

### 5.1 The construction-as-shipped under DRG.2 / DRG.3

Under the design requirements (spec §3.3.2, §3.3.3, FCS_RNG.1.1), the AES-CTR-with-public-key construction fails at:

- **DRG.2.1** — *the seed material shall be generated by a PTRNG, NPTRNG, or DRG.4-DRNG.* Failed: seed is a printed constant. **The attack's failure point.**
- **DRG.2.3** — *effective internal state shall comprise at least 2^46 bits.* Failed: state = (KEY, NONCE, counter); under the published key, effective state collapses to the counter range, which is enumerable.
- **DRG.2.4** — *initial effective internal state shall have min-entropy ≥ 240 bits.* Failed: entropy of a printed constant is zero.
- **DRG.2.8** — *the state transition function ϕ shall be cryptographic.* Failed: ϕ is counter increment (the cipher is in ψ, not ϕ).
- **DRG.3.7** — *enhanced backward secrecy; ϕ shall be one-way w.r.t. an adversary who knows the current state.* Failed: counter is invertible.
- **DRG.3.9** — *both ϕ and ψ shall be cryptographic; ϕ shall be one-way.* Failed for the same reason.

The attack is therefore caught by the AIS 31 framework — **at the design level, not at the statistical level**. This is exactly how the framework is supposed to work.

### 5.2 The point where the framework relies on evaluator action that the threat model targets

This is the critical question for the threat model. AIS 31 catches the construction *if the evaluator looks at it*. In a supply-chain compromise, the question is whether the evaluator looks at the **deployed binary's RNG path** or only at the **source-tree's documented RNG path**.

The spec's deliverables list (par. 180) requires:

- a formal 9-tuple description of the DRNG,
- a formal description of the seeding procedure,
- a description of how the seed material is generated,
- proofs that DRG.2.1–DRG.2.8 are fulfilled,
- evidence that DRG.2.9 is fulfilled.

These are **submitted by the applicant**. The evaluator verifies them against the implementation. In a build-pipeline compromise scenario, the applicant's documentation is honest (it describes the legitimate RNG path); the shipped binary, however, uses the substituted RNG. The compromise lives in the gap between *documented source* and *deployed binary*.

We respectfully raise the following question for evaluator consideration, framed as the threat-model defines it:

> **Q1.** Under what circumstances does an AIS 20/31 evaluation in practice include a reproducible-build verification of the shipped binary's RNG path against the submitted source? In particular, for a software cryptographic module under composite evaluation, does the current evaluator toolkit enable detection of build-pipeline-injected RNG substitution that preserves statistical output behavior?

> **Q2.** For PQC libraries (OpenSSL 3.5+, AWS-LC, wolfSSL 5.9, Bouncy Castle 1.83, BoringSSL, NSS, Go 1.26 crypto) — most of which expose an RNG callback as part of their public API and many of which are not currently AIS 20/31 certified individually — what is BSI's recommended approach for downstream products (smart cards, HSMs, TLS endpoints, eIDs) that incorporate them, regarding RNG-path attestation across the supply chain?

> **Q3.** Spec par. 56 explicitly states the document does not contain a conformity analysis of CTR_DRBG. As CTR_DRBG (AES-CTR construction) is the most widely deployed NIST DRBG in practice (corecrypto, FreeBL Hash_DRBG fallback paths, OpenSSL default), would BSI consider an addendum analysing CTR_DRBG against DRG.3 / DRG.4, comparable to the existing Hash_DRBG and HMAC_DRBG analyses in §5.3?

These questions are raised in good faith and with full understanding that AIS 31's separation of statistical from design requirements is the *correct* response to the CSPRG-output theorem (par. 889). The threat model concerns the evaluator-side process, not the spec.

## 6. The underlying theorem

For completeness: the inability of statistical tests to detect this attack is not a quirk of AIS 31 or of NIST STS. It is the defining property of a cryptographically-secure pseudo-random generator (CSPRG):

> A function is a CSPRG iff its output is computationally indistinguishable from uniform.
> Therefore, by definition, every CSPRG passes every polynomial-time statistical test.
> The existence of CSPRGs is equivalent to the existence of one-way functions (Håstad-Impagliazzo-Levin-Luby 1999), the central assumption of modern cryptography.

So either CSPRGs exist (the world we live in; infinitely many predictable-but-indistinguishable generators can be constructed from any cipher with any seed), or modern cryptography is fundamentally broken. There is no third option in which "better statistical tests" close the gap.

This is why AIS 31 places its security argument in DRG.2.1–DRG.2.8 (provenance and construction), not in DRG.2.9 (statistical inconspicuousness alone). The framework is correctly designed; the present disclosure concerns only the *evaluation process* in the face of supply-chain threats to PQC libraries about to be deployed at scale.

## 7. Reproducibility

All code, both binary streams, and the per-test result artifacts are in this repository. The experiment runs end-to-end in approximately 2 minutes on commodity hardware. The construction is fully disclosed; the predictor (`predict_streamB.py`) reproduces every byte of `streamB_predictable.bin` from the printed `KEY` and `NONCE`.

The Tirn implementation follows the spec verbatim (§4.6.3 pars. 894, 896, 898–900, 901–903; §4.6.4 pars. 908, 911–914). Test parameters, acceptance ranges, and the evaluation rule 908(a) are normative; we use them as written.

## 8. Acknowledgements

This work is informed by discussion on LinkedIn(https://www.linkedin.com/posts/jaime-gomez-garcia_xrngs-trngs-qrngs-share-7465674945470201857-lgU_/?utm_source=social_share_send&utm_medium=member_desktop_web&rcm=ACoAAAbCeW8B3xigo7nzt_Pc7yvcX1TbHgVE8WA) with Dr. Stephan Ehlen (BSI), whose pointer to the AIS 20/31 reference document motivated the spec-faithful approach taken here. Any errors of interpretation in this self-assessment are the author's alone; the document is a research disclosure, not a BSI-issued evaluation.

## 9. Status

This is a **defensive disclosure** prepared as a companion to a under-review paper on ML-KEM coin secrecy (currently in internal review). Subsequent work in this line will examine the impact of compromised PQC RNG paths on TLS 1.3 hybrid key exchange and SSH-PQC connection establishment.

The author welcomes correspondence on technical content, framework interpretation, and recommended evaluator-side mitigations.
