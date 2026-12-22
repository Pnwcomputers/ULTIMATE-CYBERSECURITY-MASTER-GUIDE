#!/usr/bin/env python3
"""
ram_fault_finder.py — works out which stick, slot or setting causes RAM errors.

bench_menu.py runs a RAM test, then stores one entry per run here: which sticks
were in which slots, whether XMP/EXPO was on, and the verdict. diagnose() reads
those entries and says what they prove and what to try next. The entries live in
the session file, so the job survives every power-off and stick swap.

Pure logic, no hardware access. Standard library only.

An entry: {"sticks": [{"slot": "DIMM_A2", "id": "stick 1"}], "xmp": bool, "verdict": "PASS" | "FAIL" | ...}
"""

from __future__ import annotations


def _ids(run: dict) -> tuple[str, ...]:
    return tuple(sorted(s["id"] for s in run["sticks"]))


def _where(run: dict) -> str:
    return " + ".join(f"{s['id']} in {s['slot']}" for s in run["sticks"]) + (", XMP on" if run["xmp"] else ", XMP off")


def describe(run: dict) -> str:
    return f"{_where(run)}: {run['verdict']}"


def diagnose(runs: list[dict]) -> dict:
    """
    Return {"status", "finding", "next"}. status is PASS, FAIL (cause found) or REVIEW (keep going).
    Only PASS and FAIL runs count as evidence. A later retest of the same setup adds to it, never replaces it.
    """
    runs = [r for r in runs if r["verdict"] in ("PASS", "FAIL") and r["sticks"]]
    if not runs:
        return {"status": "REVIEW", "finding": "no finished runs yet", "next": "run the RAM test with every stick installed"}
    fails = [r for r in runs if r["verdict"] == "FAIL"]
    sticks = sorted({s["id"] for r in runs for s in r["sticks"]})
    if not fails:
        return {"status": "PASS", "finding": f"no errors in {len(runs)} run(s)",
                "next": "nothing to isolate; for an intermittent fault repeat with the burn-in profile"}

    alone = [r for r in runs if len(r["sticks"]) == 1]
    stock_fail = [r for r in fails if not r["xmp"]]

    # Conflicting results for one identical setup mean the fault is intermittent.
    flaky = next((f for f in fails for p in runs if p["verdict"] == "PASS" and p["xmp"] == f["xmp"]
                  and {(s["id"], s["slot"]) for s in p["sticks"]} == {(s["id"], s["slot"]) for s in f["sticks"]}), None)
    note = " One setup both passed and failed, so the fault is intermittent: use longer tests." if flaky else ""

    if not stock_fail:
        return {"status": "FAIL" if any(not r["xmp"] for r in runs) else "REVIEW",
                "finding": ("errors only with XMP/EXPO on: the profile is not stable on this CPU and board, "
                            "the sticks pass at stock speed" if any(not r["xmp"] for r in runs)
                            else "errors with XMP/EXPO on") + note,
                "next": ("run at stock or a lower speed, or update the BIOS and retest the profile" if any(not r["xmp"] for r in runs)
                         else "turn XMP/EXPO off in the BIOS and test the same sticks again")}

    solo_fail = {i: {r["sticks"][0]["slot"] for r in alone if r["verdict"] == "FAIL" and not r["xmp"] and _ids(r) == (i,)} for i in sticks}
    solo_pass = {i: {r["sticks"][0]["slot"] for r in alone if r["verdict"] == "PASS" and _ids(r) == (i,)} for i in sticks}
    slots_fail = {s for v in solo_fail.values() for s in v}
    slots_pass = {s for v in solo_pass.values() for s in v}

    # A stick is to blame when it fails in a slot where another stick passes and no other stick fails.
    bad = [i for i in sticks if any(s in solo_pass[j] and s not in solo_fail[j]
                                    for s in solo_fail[i] for j in sticks if j != i)
           and not any(solo_fail[i] & solo_fail[j] for j in sticks if j != i)]
    if bad:
        return {"status": "FAIL", "finding": f"faulty: {', '.join(bad)}. It fails on its own at stock speed in a slot where "
                                             f"another stick passes{note}",
                "next": "replace it (the whole kit if sold as one), then clear these runs and test the final set together"}
    # A slot is to blame when two sticks fail in it and at least one of them passes elsewhere.
    bad_slots = [s for s in sorted(slots_fail) if s not in slots_pass and sum(s in solo_fail[i] for i in sticks) > 1
                 and any(s in solo_fail[i] and solo_pass[i] for i in sticks)]
    if bad_slots:
        return {"status": "FAIL", "finding": f"slot {', '.join(bad_slots)} fails with sticks that pass elsewhere: board, slot "
                                             f"contacts or CPU socket{note}",
                "next": "clean and inspect the slot, reseat the CPU and check for bent pins, then retest that slot"}
    failed_alone = [i for i in sticks if solo_fail[i]]
    if len(sticks) > 1 and set(failed_alone) == set(sticks):
        if len(slots_fail) == 1:
            slot = next(iter(slots_fail))
            return {"status": "REVIEW", "finding": f"every stick fails in {slot}{note}", "next": "test one stick in a different slot"}
        return {"status": "FAIL", "finding": f"every stick fails on its own in more than one slot: CPU memory controller, board or PSU, not the RAM{note}",
                "next": "load BIOS defaults, update the BIOS, then try the sticks in another PC or another CPU here"}
    if failed_alone:
        i = failed_alone[0]
        slot = sorted(solo_fail[i])[0]
        other = next((j for j in sticks if j != i), None)
        return {"status": "REVIEW", "finding": f"{i} fails on its own in {slot}{note}",
                "next": f"test {other} alone in {slot}: a pass there means {i} is faulty" if other
                else f"test a known-good stick alone in {slot}, or {i} in another slot"}
    untested = [i for i in sticks if not solo_pass[i]]
    if untested and len(sticks) > 1:
        slot = sorted(slots_pass)[0] if slots_pass else "the board's primary slot (usually A2)"
        return {"status": "REVIEW", "finding": f"errors with {len(fails[-1]['sticks'])} sticks installed at stock speed{note}",
                "next": f"power off and test {untested[0]} alone in {slot}, XMP/EXPO off"}
    if len(sticks) > 1:
        failed_slots = {s["slot"] for r in stock_fail for s in r["sticks"]}
        left = sorted(failed_slots - slots_pass)
        if left:
            return {"status": "REVIEW", "finding": f"every stick passes on its own, but slot {left[0]} is untested{note}",
                    "next": f"test any stick alone in {left[0]}"}
        return {"status": "FAIL", "finding": f"every stick and slot passes alone but they fail together: mismatched sticks or a memory "
                                             f"controller that cannot run them all{note}",
                "next": "use a matched kit, fewer sticks or a lower speed"}
    return {"status": "REVIEW", "finding": f"{sticks[0]} fails{note}", "next": "test it in another slot, then a known-good stick in the same slot"}
