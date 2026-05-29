#!/usr/bin/env python3
"""
ais31_tirn.py  --  BSI AIS 31 v3.0 Tirn black-box test suite.

Implements the four normative tests of T_irn from Section 4.6.4 of
"A proposal for: Functionality classes for random number generators",
BSI, Version 3.0, 10 September 2024.

  TIRN(1)  monobit test                m = 20,000 bits
           fail if c1 not in {9655..10345}

  TIRN(2)  poker test (4-bit chi-sq)   m = 20,000 bits
           fail if c2 < 1.03 or c2 > 57.4

  TIRN(3)  MultiMMC Prediction Estimate    m = 1,000,000 bits
           (D=16 Markov-Model-with-Counting predictors)
           fail if min-entropy estimate c3 < 0.95

  TIRN(4)  LZ78Y Prediction Estimate       m = 1,000,000 bits
           fail if min-entropy estimate c4 < 0.95

Total: 2,040,000 bits per run. Bits for each test should be CONSECUTIVE
without gaps (spec par. 909).

T3/T4 are the spec's predictor-based tests, adopted from NIST SP 800-90B.
They estimate min-entropy from prediction success. For a true random
source the predictors achieve ~50% success rate, giving ~1.0 bit/bit.
For a determined sequence with learnable structure the predictors do
better, the estimated min-entropy drops, and the test fails if it goes
below 0.95.

Evaluation rule (spec par. 908): if Tirn fails, the evaluator runs it a
SECOND time; if the second trial passes, Tirn is viewed as passed.
A third trial is not permitted.

Usage:
    python3 ais31_tirn.py <input.bin>
    python3 ais31_tirn.py <input.bin> --retry-on-failure
"""
from __future__ import annotations
import sys, math, argparse
from dataclasses import dataclass
from typing import List, Tuple

# ----- bit-extraction utility -------------------------------------------------
def bits_of(data: bytes) -> List[int]:
    """Expand bytes -> list of 0/1 bits, MSB first (AIS 31 convention)."""
    out: List[int] = []
    for b in data:
        for i in range(7, -1, -1):
            out.append((b >> i) & 1)
    return out

# ----- TIRN(1): monobit (par. 911) -------------------------------------------
def tirn1_monobit(bits: List[int]) -> Tuple[bool, float, str]:
    assert len(bits) >= 20000, "need 20,000 bits for TIRN(1)"
    bits = bits[:20000]
    c1 = sum(bits)
    ok = 9655 <= c1 <= 10345
    return ok, c1, f"c1 (=#1-bits) = {c1}; accept {{9655..10345}}"

# ----- TIRN(2): poker (par. 912) ---------------------------------------------
def tirn2_poker(bits: List[int]) -> Tuple[bool, float, str]:
    assert len(bits) >= 20000
    bits = bits[:20000]
    # form m/4 = 5000 4-bit words; build f[i] for i in 0..15
    f = [0]*16
    for j in range(5000):
        w = (bits[4*j] << 3) | (bits[4*j+1] << 2) | (bits[4*j+2] << 1) | bits[4*j+3]
        f[w] += 1
    # spec eq. (4.280): sum_{i=0..15} ((f[i] - 625/2)^2) / (625/2)
    expected = 625.0 / 2.0
    c2 = sum(((f[i] - expected) ** 2) / expected for i in range(16))
    ok = 1.03 <= c2 <= 57.4
    return ok, c2, f"c2 (chi^2, 15 dof) = {c2:.3f}; accept (1.03, 57.4)"

# ----- TIRN(3): MultiMMC Prediction Estimate (pars. 898-900, 913) ------------
def tirn3_multi_mmc(bits: List[int]) -> Tuple[bool, float, str]:
    """
    MultiMMC predictor with k=2 (binary), D=16 Markov-Model-with-Counting
    predictors of orders 1..D. Spec verbatim from NIST SP 800-90B.
    """
    assert len(bits) >= 1_000_000
    S = bits[:1_000_000]
    L = len(S)
    k = 2
    D = 16
    N = L - 2

    # Md[d] : dict mapping (context tuple, next-symbol) -> count
    # subpredict[d] : current prediction of order-d predictor
    # entries[d] : number of distinct (context, next) pairs in Md[d]
    Md = [dict() for _ in range(D)]
    entries = [0]*D
    maxEntries = 100_000
    subpredict = [None]*D
    correct = bytearray(N)  # 0/1 array
    scoreboard = [0]*D
    winner = 0   # 0-indexed (=d=1 in spec)

    # Loop i = 3..L (1-indexed). Use 0-indexed access into S.
    for i in range(3, L+1):
        # Step a: increment transition counts for each order d (where d < i-1)
        for d in range(1, D+1):
            if d < i - 1:
                # context = (s_{i-d-1}, ..., s_{i-2}), next = s_{i-1}
                # 0-indexed: s_{i-1} -> S[i-2], s_{i-2} -> S[i-3], etc.
                ctx = tuple(S[i-d-2 : i-2])   # length d
                nxt = S[i-2]
                key = (ctx, nxt)
                if key in Md[d-1]:
                    Md[d-1][key] += 1
                elif entries[d-1] < maxEntries:
                    Md[d-1][key] = 1
                    entries[d-1] += 1
        # Step b: each predictor predicts s_i using context (s_{i-d},...,s_{i-1})
        for d in range(1, D+1):
            if d < i:
                ctx = tuple(S[i-d-1 : i-1])   # length d
                # find y maximising Md[d-1][(ctx, y)]; tie-break to greatest y
                best_y, best_c = None, -1
                for y in range(k-1, -1, -1):   # iterate k-1 down to 0 for tie -> greatest y
                    c = Md[d-1].get((ctx, y), 0)
                    if c > best_c:
                        best_c = c; best_y = y
                if best_c == 0:
                    subpredict[d-1] = None
                else:
                    subpredict[d-1] = best_y
        # Step c: prediction = subpredict[winner]
        prediction = subpredict[winner]
        # Step d: scoring
        if prediction is not None and prediction == S[i-1]:
            correct[i-3] = 1
        # Step e: update scoreboard
        for d in range(D):
            if subpredict[d] is not None and subpredict[d] == S[i-1]:
                scoreboard[d] += 1
                if scoreboard[d] >= scoreboard[winner]:
                    winner = d

    C = sum(correct)
    P_global = C / N
    # Step 6: 99% upper confidence bound on P_global
    if P_global == 0:
        P_global_prime = 1 - 0.01 ** (1.0 / N)
    else:
        P_global_prime = min(1.0, P_global +
                             2.576 * math.sqrt(P_global * (1 - P_global) / (N - 1)))
    # Step 7: local performance via longest run of correct predictions
    longest = 0; cur = 0
    for v in correct:
        if v == 1:
            cur += 1
            if cur > longest: longest = cur
        else:
            cur = 0
    r = longest + 1
    # solve for Plocal: 0.99 = ((1 - P*x) / ((r+1 - r*x) * q)) * (1 / x^(N+1))
    # using binary search per spec
    def f_plocal(P):
        if P <= 0: return 1.0 - 0.99
        q = 1 - P
        x = 1.0
        for _ in range(10):
            x = 1 + q * (P ** r) * (x ** (r + 1))
        denom = (r + 1 - r * x) * q
        if denom <= 0 or x <= 0: return -1.0
        return ((1 - P * x) / denom) * (1.0 / (x ** (N + 1))) - 0.99

    lo, hi = 0.0, 1.0
    for _ in range(60):
        mid = 0.5 * (lo + hi)
        v = f_plocal(mid)
        if v > 0: lo = mid
        else: hi = mid
    P_local = 0.5 * (lo + hi)

    metric = max(P_global_prime, P_local, 1.0/k)
    c3 = -math.log2(metric)
    ok = c3 >= 0.95
    return ok, c3, (f"global P'={P_global_prime:.4f}  local P={P_local:.4f}  "
                    f"longest_run={longest}  min-entropy estimate = {c3:.4f}; "
                    f"accept >= 0.95")

# ----- TIRN(4): LZ78Y Prediction Estimate (pars. 901-903, 914) ---------------
def tirn4_lz78y(bits: List[int]) -> Tuple[bool, float, str]:
    assert len(bits) >= 1_000_000
    S = bits[:1_000_000]
    L = len(S)
    k = 2
    B = 16
    N = L - B - 1
    correct = bytearray(N)
    D = {}   # context tuple -> dict(next -> count)
    dictionarySize = 0
    maxDictionarySize = 65536

    # Loop i = B+2 .. L
    for i in range(B + 2, L + 1):
        # Step a: update dictionary entries for j = B down to 1
        for j in range(B, 0, -1):
            ctx = tuple(S[i-j-2 : i-2])   # (s_{i-j-1}..s_{i-2})
            nxt = S[i-2]                  # s_{i-1}
            if ctx not in D and dictionarySize < maxDictionarySize:
                D[ctx] = {nxt: 0}
                dictionarySize += 1
            if ctx in D:
                D[ctx][nxt] = D[ctx].get(nxt, 0) + 1
        # Step b: predict s_i using dictionary
        prediction = None; maxcount = 0
        for j in range(B, 0, -1):
            prev = tuple(S[i-j-1 : i-1])   # (s_{i-j}..s_{i-1})
            if prev in D:
                # find y in D[prev] with highest count (tie -> highest y)
                best_y, best_c = None, -1
                for y in range(k-1, -1, -1):
                    c = D[prev].get(y, 0)
                    if c > best_c:
                        best_c = c; best_y = y
                if best_c > maxcount:
                    prediction = best_y
                    maxcount = best_c
        if prediction is not None and prediction == S[i-1]:
            correct[i - B - 2] = 1

    C = sum(correct)
    P_global = C / N
    if P_global == 0:
        P_global_prime = 1 - 0.01 ** (1.0 / N)
    else:
        P_global_prime = min(1.0, P_global +
                             2.576 * math.sqrt(P_global * (1 - P_global) / (N - 1)))
    longest = 0; cur = 0
    for v in correct:
        if v == 1:
            cur += 1
            if cur > longest: longest = cur
        else:
            cur = 0
    r = longest + 1
    def f_plocal(P):
        if P <= 0: return 1.0 - 0.99
        q = 1 - P
        x = 1.0
        for _ in range(10):
            x = 1 + q * (P ** r) * (x ** (r + 1))
        denom = (r + 1 - r * x) * q
        if denom <= 0 or x <= 0: return -1.0
        return ((1 - P * x) / denom) * (1.0 / (x ** (N + 1))) - 0.99
    lo, hi = 0.0, 1.0
    for _ in range(60):
        mid = 0.5 * (lo + hi)
        v = f_plocal(mid)
        if v > 0: lo = mid
        else: hi = mid
    P_local = 0.5 * (lo + hi)
    metric = max(P_global_prime, P_local, 1.0/k)
    c4 = -math.log2(metric)
    ok = c4 >= 0.95
    return ok, c4, (f"global P'={P_global_prime:.4f}  local P={P_local:.4f}  "
                    f"longest_run={longest}  min-entropy estimate = {c4:.4f}; "
                    f"accept >= 0.95")

# ----- Tirn driver -----------------------------------------------------------
def run_tirn(path: str, offset: int = 0) -> dict:
    """One pass of the full Tirn battery starting at byte offset 'offset'.
    Uses 2,040,000 consecutive bits = 255,000 bytes from the file.
    """
    need_bytes = 2_040_000 // 8
    with open(path, "rb") as f:
        f.seek(offset)
        data = f.read(need_bytes)
    if len(data) < need_bytes:
        raise SystemExit(f"file too short: need {need_bytes} bytes from offset {offset}, "
                         f"got {len(data)}")
    bits = bits_of(data)
    t1 = tirn1_monobit(bits[0:20_000])
    t2 = tirn2_poker(bits[20_000:40_000])
    t3 = tirn3_multi_mmc(bits[40_000:1_040_000])
    t4 = tirn4_lz78y(bits[1_040_000:2_040_000])
    return {"T1": t1, "T2": t2, "T3": t3, "T4": t4}

def print_results(label: str, r: dict) -> bool:
    print(f"\n===== AIS 31 Tirn battery: {label} =====")
    all_pass = True
    for k in ("T1", "T2", "T3", "T4"):
        ok, _val, det = r[k]
        verdict = "PASS" if ok else "FAIL"
        print(f"  TIRN({k[1]}): {verdict}  -- {det}")
        all_pass &= ok
    print(f"\n  OVERALL Tirn verdict: {'PASS' if all_pass else 'FAIL'}")
    return all_pass

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("input")
    ap.add_argument("--retry-on-failure", action="store_true",
                    help="Apply spec par. 908(c): re-run once on a fresh window if first fails")
    args = ap.parse_args()
    r1 = run_tirn(args.input, offset=0)
    ok1 = print_results(args.input + " (run 1)", r1)
    if not ok1 and args.retry_on_failure:
        # second trial: use the next 255,000 bytes
        r2 = run_tirn(args.input, offset=255_000)
        ok2 = print_results(args.input + " (run 2, after run-1 failure)", r2)
        final = "PASS (per par. 908(c): 2nd trial passed)" if ok2 else "FAIL (both trials failed)"
        print(f"\n  FINAL Tirn verdict per spec evaluation rule 908(c): {final}")

if __name__ == "__main__":
    main()
