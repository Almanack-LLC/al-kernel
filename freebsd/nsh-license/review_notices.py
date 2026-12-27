#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Almanack LLC
#
# Propose rows of notices.tsv: for each license file given, the licenses whose
# whole SPDX template body it holds (nshclosure.body_matches), one row per
# distinct file (by sha256). Prints the rows; a person reviews them before
# they go into notices.tsv, which is all the gate reads.
#
#   python3 -I review_notices.py TEMPLATES_DIR FILE...
#
# TEMPLATES_DIR holds SPDX license-list-data's template/ID.template.txt; each
# must be the one spdx-templates.tsv pins. A file over 256 KiB, or one whose
# check takes longer than 10 s, is reported and gets no row.
import hashlib
import importlib.util
import os
import signal
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("nshclosure", os.path.join(HERE, "nshclosure.py"))
nc = importlib.util.module_from_spec(spec)
spec.loader.exec_module(nc)


def templates(directory):
    out = {}
    for r in nc.load_tsv(os.path.join(HERE, "spdx-templates.tsv"), ["id", "git_blob", "sha256"]):
        f = os.path.join(directory, r["id"] + ".template.txt")
        if not os.path.isfile(f) or nc.sha(f) != r["sha256"]:
            raise SystemExit(f"{f} is not the pinned SPDX template {r['sha256'][:12]}")
        out[r["id"]] = open(f, encoding="utf-8").read()
    return out


class Slow(Exception):
    pass


def holds(tpls, data, seconds=10):
    """The licenses data holds in full; None if it is too large or too slow."""
    if len(data) > 256 << 10:
        return None
    text = data.decode("utf-8", "replace")

    def alarm(*_):
        raise Slow()
    old = signal.signal(signal.SIGALRM, alarm)
    signal.alarm(seconds)
    try:
        return sorted(lic for lic, t in tpls.items() if nc.body_matches(t, text))
    except Slow:
        return None
    finally:
        signal.alarm(0)
        signal.signal(signal.SIGALRM, old)


def main():
    tpls = templates(sys.argv[1])
    seen = {}
    for f in sys.argv[2:]:
        data = open(f, "rb").read()
        h = hashlib.sha256(data).hexdigest()
        if h in seen:
            continue
        got = holds(tpls, data)
        seen[h] = got
        if got is None:
            print(f"# no row (too large or too slow): {f}", file=sys.stderr)
        elif got:
            print(f"{h}\t{','.join(got)}\t{f}")
        else:
            print(f"# no full text: {f}", file=sys.stderr)


if __name__ == "__main__":
    main()
