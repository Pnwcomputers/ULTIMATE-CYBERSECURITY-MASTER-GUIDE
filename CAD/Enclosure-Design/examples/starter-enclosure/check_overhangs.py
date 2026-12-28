#!/usr/bin/env python3
"""Check an ASCII STL in its print pose for surfaces that would need support.

A facet passes when it is on the bed, faces up or sideways, or leans no more
than the limit from vertical. A flat downward patch above the bed is a bridge
when solid material meets it from below at both ends of the X or the Y axis;
the shorter such span must be within the bridge limit. A flat patch held on one
side only is a ledge, and it must stay narrower than the ledge limit. Spans are
measured along X and Y, so a diagonal bridge is overestimated.

Usage:   check_overhangs.py part.stl [--max-angle 45] [--max-bridge 10]
Exit code 0 = printable without support by these rules, 1 = not, 2 = bad file.
Geometry only: it does not know your printer, cooling or material.
"""
from __future__ import annotations

import argparse
import math
import sys


def read_ascii_stl(path: str) -> list[tuple]:
    triangles, points = [], []
    with open(path, encoding="ascii") as handle:
        for line in handle:
            words = line.split()
            if words[:1] == ["vertex"]:
                points.append(tuple(float(value) for value in words[1:4]))
                if len(points) == 3:
                    triangles.append(tuple(points))
                    points = []
    return triangles


def normal(tri: tuple) -> tuple[float, float, float] | None:
    a, b, c = tri
    u = [b[i] - a[i] for i in range(3)]
    v = [c[i] - a[i] for i in range(3)]
    n = (u[1] * v[2] - u[2] * v[1], u[2] * v[0] - u[0] * v[2], u[0] * v[1] - u[1] * v[0])
    length = math.sqrt(sum(value * value for value in n))
    return None if length < 1e-9 else tuple(value / length for value in n)


def patches(triangles: list[tuple]) -> list[list[tuple]]:
    """Group triangles that share a vertex."""
    parent = list(range(len(triangles)))

    def find(i: int) -> int:
        while parent[i] != i:
            parent[i] = parent[parent[i]]
            i = parent[i]
        return i

    owner: dict[tuple, int] = {}
    for index, tri in enumerate(triangles):
        for point in tri:
            key = tuple(round(value, 3) for value in point)
            if key in owner:
                parent[find(index)] = find(owner[key])
            else:
                owner[key] = index
    groups: dict[int, list[tuple]] = {}
    for index, tri in enumerate(triangles):
        groups.setdefault(find(index), []).append(tri)
    return list(groups.values())


def key(point: tuple) -> tuple:
    return tuple(round(value, 3) for value in point)


def edges(tri: tuple) -> list[frozenset]:
    a, b, c = (key(point) for point in tri)
    return [frozenset((a, b)), frozenset((b, c)), frozenset((c, a))]


def bridge_span(patch: list[tuple], neighbors: dict[frozenset, list[tuple]]) -> tuple[float, float | None]:
    """Return (shorter side of the patch, shortest anchored span or None)."""
    members = set(patch)
    anchored = [tuple(edge) for tri in patch for edge in edges(tri) if len(edge) == 2
                and any(other not in members and min(point[2] for point in other) < tri[0][2] - 0.01
                        for other in neighbors[edge])]
    sides, spans = [], []
    for axis in (0, 1):
        values = [point[axis] for tri in patch for point in tri]
        low, high = min(values), max(values)
        side = high - low
        sides.append(side)
        reach = 0.25 * side
        # Each end needs an anchored edge running across the axis, not just a corner.
        if all(any(abs(a[axis] - end) <= reach and abs(b[axis] - end) <= reach
                   and abs(a[1 - axis] - b[1 - axis]) > 0.1 for a, b in anchored)
               for end in (low, high)):
            spans.append(side)
    return min(sides), min(spans) if spans else None


def check(triangles: list[tuple], max_angle: float, max_bridge: float, max_ledge: float) -> dict:
    neighbors: dict[frozenset, list[tuple]] = {}
    for tri in triangles:
        for edge in edges(tri):
            neighbors.setdefault(edge, []).append(tri)
    bed = min(point[2] for tri in triangles for point in tri)
    steepest, flat, failures = 0.0, [], []
    for tri in triangles:
        n = normal(tri)
        if n is None or n[2] >= -1e-6 or max(point[2] for point in tri) - bed < 0.02:
            continue
        angle = math.degrees(math.asin(min(1.0, -n[2])))  # 0 = vertical wall, 90 = flat ceiling
        if angle > 89.0:
            flat.append(tri)
        elif angle > max_angle + 0.5:                     # 0.5 degree for faceted curves
            failures.append(f"{angle:.1f} degrees from vertical near {tri[0]}")
        else:
            steepest = max(steepest, angle)
    longest, widest = 0.0, 0.0
    groups = patches(flat)
    for patch in groups:
        side, span = bridge_span(patch, neighbors)
        if span is None:
            widest = max(widest, side)
            if side > max_ledge:
                failures.append(f"{side:.2f} mm unsupported ledge near {patch[0][0]}")
        else:
            longest = max(longest, span)
            if span > max_bridge:
                failures.append(f"{span:.2f} mm bridge near {patch[0][0]}")
    return {"steepest": steepest, "flat": len(groups), "longest": longest, "widest": widest,
            "failures": failures}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("stl", nargs="+")
    parser.add_argument("--max-angle", type=float, default=45.0, help="degrees from vertical (default 45)")
    parser.add_argument("--max-bridge", type=float, default=10.0, help="millimeters (default 10)")
    parser.add_argument("--max-ledge", type=float, default=0.3, help="millimeters (default 0.3)")
    args = parser.parse_args()
    status = 0
    for path in args.stl:
        try:
            triangles = read_ascii_stl(path)
        except (OSError, UnicodeDecodeError, ValueError) as error:
            print(f"ERROR {path}: {error}", file=sys.stderr)
            return 2
        if not triangles:
            print(f"ERROR {path}: no facets (is it an ASCII STL?)", file=sys.stderr)
            return 2
        result = check(triangles, args.max_angle, args.max_bridge, args.max_ledge)
        verdict = "FAIL" if result["failures"] else "PASS"
        print(f"{verdict} {path}: steepest overhang {result['steepest']:.1f} degrees from vertical, "
              f"{result['flat']} flat spot(s), longest bridge {result['longest']:.2f} mm, "
              f"widest ledge {result['widest']:.2f} mm")
        for failure in result["failures"][:10]:
            print(f"  {failure}")
        status = max(status, 1 if result["failures"] else 0)
    return status


if __name__ == "__main__":
    sys.exit(main())
