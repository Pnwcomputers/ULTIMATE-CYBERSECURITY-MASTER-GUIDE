# 📝 11 — Field Worksheet & Practice Exercises

<a id="top"></a>

<div align="center">

**Record each measurement setup and practice the method with controlled examples.**

*Part of the [ULTIMATE CYBERSECURITY MASTER GUIDE](../../README.md) · [SDR & RF](../README.md)*

![NanoVNA](https://img.shields.io/badge/Hardware-NanoVNA--H_%26_H4-blue?style=for-the-badge)
![Focus](https://img.shields.io/badge/Focus-Field_Worksheet_and_Practice_Exercises-green?style=for-the-badge)
![Chapter](https://img.shields.io/badge/Chapter-11_of_12-orange?style=for-the-badge)

</div>

**⚡ Jump to:** [Part 1 — Measurement Worksheet](#-part-1--measurement-worksheet)

[← NanoVNA Index](README.md) · [SDR & RF](../README.md)

## 🎯 Purpose

Provide reusable measurement records and exercises for learning the instrument.

Two things here: a **worksheet** to copy for every job, and a set of
**exercises** that teach the instrument using known loads rather than guesswork
on an antenna.

Work the exercises before the first customer job. Each one takes minutes and
each one inoculates you against a specific mistake that is otherwise expensive
to learn in the field.

## ⚙️ Function

Pair a copy-per-job worksheet with known-load and baseline-comparison activities.

## 🏆 Goal

Build repeatable habits and preserve enough context to compare future measurements.

## 📋 When To Use

- Documenting a measurement or adjustment session.
- Practicing calibration, impedance interpretation, or sweep comparisons.

## 📑 Table Of Contents

- [Part 1 — Measurement Worksheet](#-part-1--measurement-worksheet)
- [Part 2 — Stop & Diagnose Before Trimming If…](#-part-2--stop--diagnose-before-trimming-if)
- [Part 3 — Practice Exercises](#️-part-3--practice-exercises)
- [See Also](#-see-also)

<a id="part-1--measurement-worksheet"></a>
## 📝 Part 1 — Measurement Worksheet

Every blank Entry cell is **intentional private operator input**, not a missing instrument specification or an example of an actual result. Supply readings and metadata from the device you used, with units, firmware and observation time; write **Not measured** for skipped measurements and **Not recorded** for unknown history. Never copy a worked-example sweep into a client record as if it came from an analyzer.

Copy this section for each test. The metadata block is not bureaucracy: a sweep
without its calibration plane, cable set and antenna geometry recorded is not
comparable to anything, which means it cannot serve as a baseline, which was
most of the point of taking it.

### Identity

| Field | Entry |
|---|---|
| Date / time / timezone | |
| Operator | |
| Site / customer | |
| Job or ticket reference | |
| Analyzer model (H / H4) | |
| Hardware revision (`CONFIG → VERSION`) | |
| Firmware version | |
| Antenna / DUT make, model or design | |
| Intended frequency range | |
| System reference impedance | 50 Ω / 75 Ω / other |
| Goal / acceptance requirement | |

<a id="setup-and-calibration"></a>
### Setup & Calibration

| Field | Entry |
|---|---|
| **Reference plane — exact connector and location** | |
| Feedpoint test, or complete-system test? | |
| Test leads and adapters in the path | |
| Calibration standards used / identifying marks | |
| Calibration slot number and date | |
| Sweep start / stop / points | |
| Averaging or bandwidth settings, if available | |
| Electrical delay / transform settings | |
| **Check device, expected response, tolerance, actual result** | |
| Correction indicator present? (`C`, not `c`) | |
| Mounting height and orientation | |
| Radials / counterpoise / ground plane | |
| Balun or choke, and its location | |
| Coax type, length, velocity factor | |
| Nearby objects / vehicle state / enclosure state | |
| Battery-only or USB-connected? | |

<a id="baseline-and-final-readings"></a>
### Baseline & Final Readings

| Measurement | Baseline | Final |
|---|---|---|
| SWR at low required edge | | |
| SWR at target | | |
| SWR at high required edge | | |
| Minimum SWR, and its frequency | | |
| S11 LOGMAG at target (dB) | | |
| R + jX at target | | |
| Zero-reactance frequency near target | | |
| Chosen SWR threshold | | |
| Lower threshold crossing | | |
| Upper threshold crossing | | |
| **Matching bandwidth** | | |
| Complete-system SWR at radio connection | | |
| Repeatability check (stable / shifts) | | |

### Checks

| Check | Result |
|---|---|
| Common-mode hand test | stable / shifts |
| Choke installed? | yes / no |
| TDR distance to far end (m) | measured: ______ expected: ______ |
| Feedline one-way loss (dB @ ____ MHz) | measured: ______ spec: ______ |
| Known load rechecked after testing | |

### Adjustment Log

One row per change. **One change per row** — that is the whole discipline.

| Step | Single change made | Physical dimension / value | Resonance | SWR at target | R + jX at target | Notes |
|---|---|---|---|---|---|---|
| 0 | Baseline | | | | | |
| 1 | | | | | | |
| 2 | | | | | | |
| 3 | | | | | | |
| 4 | | | | | | |
| 5 | Final secured assembly | | | | | |

### Files Archived

- Baseline `.s1p`:
- Baseline screenshot:
- Final `.s1p`:
- Final screenshot:
- Additional band sweeps:
- TDR trace:
- Compared against baseline file:
- `s1pdiff` verdict:

### Conclusion

- Meets stated matching requirement? **yes / no / partially**
- Remaining faults or uncertainty:
- Properties **not** measured (gain, efficiency, pattern, power handling):
- Recommended follow-up:

<a id="part-2--stop-and-diagnose-before-trimming-if"></a>
## 🩹 Part 2 — Stop & Diagnose Before Trimming If…

A short list worth reading before every adjustment session. Any one of these
means the measurement is not yet trustworthy, and trimming against an
untrustworthy measurement wastes metal and time.

- The calibration load does not read correctly.
- The trace jumps when a connector is flexed.
- You cannot confidently identify which feature is the intended resonance.
- The result depends strongly on hand or cable position.
- You are measuring through unknown or highly lossy coax.
- A complex antenna has no documented adjustment method and you are guessing.
- The reading is not repeatable across consecutive sweeps.

**A good final result is repeatable, taken at a known plane, and useful across
the whole intended range.** A reproducible 1.4:1 across the band you actually
use beats a momentary 1.01:1 that only happens when you hold the coax a
particular way.

<a id="part-3--practice-exercises"></a>
## 🏋️ Part 3 — Practice Exercises

All exercises use passive, unpowered devices. Do them in order.

### Exercise 1 — The Known Standards

**Do:** Calibrate. Then measure the 50 Ω load, the open, and the short in turn,
looking at both SWR and the Smith chart.

**Expect:** Load at the centre, near 1:1. Open at the far right, high SWR. Short
at the far left, high SWR.

**The lesson:** *Reflection magnitude alone does not identify an impedance.* Open
and short both reflect essentially everything and read almost identical SWR, yet
they are opposite impedances. Phase is what distinguishes them — and phase is
what your SWR meter was throwing away.

---

### Exercise 2 — Resonance Is Not Matching

**Do:** Measure a non-inductive 100 Ω RF resistor in a compact fixture, at a
frequency low enough that fixture parasitics are small.

**Expect:** Reactance near zero. SWR near **2:1**.

**The lesson:** A load can have negligible reactance and still be mismatched.
In a 50 Ω system, the 100 Ω resistor demonstrates resistance mismatch without
requiring a resonant circuit or antenna.
See [05 §5.4](05-antenna-tuning.md#54-fixing-the-match-impedance-transformation).

---

### Exercise 3 — Which Way Does Length Move Resonance?

**Do:** Measure a telescoping whip on a fixed counterpoise. Record the
fundamental resonance. Extend it by a known amount. Re-measure with everything
else untouched.

**Expect:** Resonance moves **down** as the whip gets longer.

**The lesson:** Builds the reflex you need for every tuning job, and — more
importantly — shows you the *magnitude* of the effect on your own hardware, so
your first real trim is an informed guess rather than a wild one.

---

### Exercise 4 — The Reference Plane Is Real

**Do:**
1. Calibrate at the VNA connector. Measure a stable mismatched load (a 100 Ω
   resistor, or an antenna) directly. Record the Smith point and SWR.
2. Without recalibrating, insert a known low-loss cable and measure the same load
   through it. Record again.
3. Now recalibrate at the **far end** of that cable and measure the load a third
   time.

**Expect:** Step 2 can rotate the Smith point while keeping SWR roughly
unchanged. The rotation depends on the cable's electrical length and wraps at
half-wavelength intervals. Compare across several frequencies if the points
nearly coincide. Step 3 should recover a result close to step 1 when the
calibrations and connections are repeatable.

**The lesson:** The cable transformed the *displayed impedance* without changing
the mismatch much. Calibrating at the load plane removes that transformation.

---

### Exercise 5 — How Attenuation Fakes A Good Match

**Do:** Measure a mismatched load directly. Then insert a known matched
attenuator (6 or 10 dB) ahead of it, keeping the original input-plane
calibration, and measure again.

**Expect:** The measured SWR improves markedly. A 10 dB pad in front of a 3:1
load will read close to 1.1:1.

**The lesson:** **A better-looking SWR does not mean more useful power reaches
the load.** This is exactly what a long, lossy, degraded feedline does to your
measurements — and why the flattest antenna on an old installation is often the
one with the worst coax. Pair this with the arithmetic in
[03 §3.2](03-calibration.md#why-the-plane-changes-the-answer-with-numbers).

---

### Exercise 6 — Find The Resolution Limit Yourself

**Do:** Take any antenna with a reasonably sharp resonance. Sweep it at the
widest span your unit offers and find the dip. Then narrow the span in stages,
recalibrating each time, and watch the dip.

**Expect:** At wide spans the dip is shallow, ragged, or invisible. As the span
narrows, its true depth and shape emerge.

**The lesson:** For a linear sweep, `point spacing = Span / (Points − 1)`.
A feature narrower than that spacing can fall between samples. A sample may
also hit part of a dip without capturing its depth or shape. Narrow the span
or increase the point count to measure it with more samples.

---

### Exercise 7 — Verify The TDR Distance Scale

**Do:** Take a coax of accurately known length. Leave the far end open, set up
TDR per [06 §6.1](06-cables-filters-other-uses.md#61-tdr--time-domain-reflectometry),
enter the correct velocity factor, and read the distance to the end.

**Expect:** The reported distance matches the physical length.

**If it doesn't:** You have learned which convention your firmware wants —
`0.66` versus `66` — or whether it reports one-way distance or round-trip time,
before a customer's fault depended on it. Also try the far end shorted and note
the polarity difference.

**The lesson:** Calibrate your understanding of the tool against a known answer
*before* using it to find an unknown one.

---

### Exercise 8 — Build Your First Baseline Pair

**Do:** Pick any antenna. Sweep it, export `.s1p`, and archive it with full
worksheet metadata. Change something small and reversible — move the coax, add a
ferrite, tilt a radial. Sweep and export again. Then:

```bash
# From SDR/nanovna, with both exports in the current directory.
# Set this to the target frequency in MHz, within both exported sweeps.
target_mhz=7.150
python3 tools/s1pdiff.py diff baseline.s1p modified.s1p --at "$target_mhz"
```

**Expect:** The tool quantifies a change you made deliberately and know the size
of.

**The lesson:** This is the entire service workflow in miniature — baseline,
change, compare, evidence. Do it once on a change you control, so you trust the
output when the change is a customer's mystery fault.
See [tools/README.md](tools/README.md).

---

[← Antenna types & special cases](10-antenna-types-and-special-cases.md) |
[Next: Sources & scope →](12-sources-and-scope.md)

---

<div align="center">

[↑ Back to Top](#top) · [NanoVNA Index](README.md) · [SDR & RF](../README.md)

</div>

## 📎 See Also

- [05 — Antenna Tuning & Matching](05-antenna-tuning.md)
- [03 — Calibration & Reference Planes](03-calibration.md)
- [06 — Cables, Filters & Other Measurements](06-cables-filters-other-uses.md)
- [10 — Antenna Types & Special Cases](10-antenna-types-and-special-cases.md)
- [12 — Sources, Scope & Verification Limits](12-sources-and-scope.md)

---

<!-- guide-footer -->
[Section Index](./README.md) | [Master Index](../../README.md) | [Start Here](../../START_HERE.md) | [Documentation Index](../../DOCUMENTATION_INDEX.md) | [Legal Notice](../../LEGAL.md)
<!-- /guide-footer -->
