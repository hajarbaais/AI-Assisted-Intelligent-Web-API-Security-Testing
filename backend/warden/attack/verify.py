"""Deterministic verification helpers (Member A, Sprint 3).

A candidate becomes a *verified* finding only when one of these proves it:
- reflected(): the exact marker is echoed in the response (needed, not sufficient, for XSS);
- differential(): a true-vs-false pair of payloads changes the answer the way a real
  boolean-blind bug would, while a sanity pair does not (controls for noise);
- confirm_timing(): a delaying payload is slower than the baseline *every* time, with a
  clear gap (time-based blind SQLi / command injection), not a single lucky slow request.

OAST (out-of-band) verification lives in oast.py; browser-executed XSS in the XSS plugin.
"""
from __future__ import annotations

import statistics
import time
from dataclasses import dataclass

import httpx


def reflected(resp: httpx.Response | None, marker: str) -> bool:
    return resp is not None and marker in resp.text


def _signature(resp: httpx.Response | None) -> tuple:
    if resp is None:
        return (None, None, None)
    return (resp.status_code, len(resp.content), _words(resp))


def _words(resp: httpx.Response) -> int:
    return resp.text.count(" ")


def similar(a: httpx.Response | None, b: httpx.Response | None, *, length_tol: float = 0.02) -> bool:
    """Two responses look 'the same page' (status equal, length within tolerance)."""
    sa, sb = _signature(a), _signature(b)
    if sa[0] != sb[0] or sa[1] is None or sb[1] is None:
        return sa[0] == sb[0]
    big = max(sa[1], sb[1], 1)
    return abs(sa[1] - sb[1]) / big <= length_tol


@dataclass
class DiffResult:
    verified: bool
    reason: str
    true_sig: tuple
    false_sig: tuple


def differential(true_resp, false_resp, control_true=None, control_false=None) -> DiffResult:
    """Boolean-blind proof: TRUE and FALSE payloads give different pages, but the control pair
    (two syntactically different yet logically equal inputs) gives the SAME page."""
    t, f = _signature(true_resp), _signature(false_resp)
    if true_resp is None or false_resp is None:
        return DiffResult(False, "no response", t, f)
    if similar(true_resp, false_resp):
        return DiffResult(False, "TRUE and FALSE look identical", t, f)
    if control_true is not None and control_false is not None and not similar(control_true, control_false):
        return DiffResult(False, "control pair also differs (page is unstable)", t, f)
    return DiffResult(True, f"TRUE {t} vs FALSE {f}", t, f)


@dataclass
class TimingResult:
    verified: bool
    reason: str
    baseline_median: float
    injected_median: float
    samples: int


def confirm_timing(sample_injected, sample_baseline, delay: float, *, rounds: int = 4) -> TimingResult:
    """Call sample_*() `rounds` times (each returns elapsed seconds). Verified only when every
    injected sample is slower than every baseline sample AND the median gap is close to `delay`."""
    base = sorted(sample_baseline() for _ in range(rounds))
    inj = sorted(sample_injected() for _ in range(rounds))
    base = [x for x in base if x is not None]
    inj = [x for x in inj if x is not None]
    if len(base) < rounds or len(inj) < rounds:
        return TimingResult(False, "a request failed", _med(base), _med(inj), min(len(base), len(inj)))
    bmed, imed = statistics.median(base), statistics.median(inj)
    if min(inj) <= max(base):
        return TimingResult(False, f"overlap: min injected {min(inj):.2f}s <= max baseline {max(base):.2f}s",
                            bmed, imed, rounds)
    if imed - bmed < delay * 0.6:
        return TimingResult(False, f"gap {imed - bmed:.2f}s too small for a {delay:.0f}s delay", bmed, imed, rounds)
    return TimingResult(True, f"baseline ~{bmed:.2f}s, injected ~{imed:.2f}s (delay {delay:.0f}s)",
                        bmed, imed, rounds)


def _med(xs):
    return statistics.median(xs) if xs else 0.0


def timed(fn) -> float | None:
    """Run fn() (a request), return elapsed seconds, or None if it returned None/raised."""
    t0 = time.monotonic()
    try:
        r = fn()
    except httpx.HTTPError:
        return None
    return None if r is None else time.monotonic() - t0
