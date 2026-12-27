#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Almanack LLC
#
# Tests of closure.py's release gate against spdx-allow.tsv: expressions
# that must pass, and malformed, GPL-family and unknown ones that must fail.
#
#   python3 -I freebsd/root/test_gate.py
import importlib.util
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("closure", os.path.join(HERE, "closure.py"))
closure = importlib.util.module_from_spec(spec)
spec.loader.exec_module(closure)
ALLOW = closure.load_allow(os.path.join(HERE, "spdx-allow.tsv"))

PASS = [
    "BSD-2-Clause",
    "(BSD-2-Clause)",
    "((BSD-2-Clause))",
    "(BSD-3-Clause AND ISC)",
    "BSD-2-Clause AND BSD-2-Clause(no SPDX)",
    "MIT OR Apache-2.0 WITH LLVM-exception",
    "Apache-2.0 WITH LLVM-exception",
    "(Apache-2.0 WITH LLVM-exception) AND MIT",
    "(BSD-4-Clause AND BSD-2-Clause)",
    "BSD-2-Clause AND LicenseRef-public-domain",
    "  MIT  AND  ISC  ",
]

FAIL = [
    # malformed
    "", "   ", "AND", "OR", "WITH", "()", "( )", "(", ")", "((MIT)",
    "(MIT))", "MIT OR", "OR MIT", "MIT AND", "AND MIT", "MIT MIT",
    "MIT AND AND ISC", "MIT OR OR ISC", "MIT WITH", "WITH LLVM-exception",
    "MIT ()", "() MIT", "(MIT) (ISC)", "MIT AND ()", "(MIT OR)",
    "Apache-2.0 WITH LLVM-exception WITH LLVM-exception",
    "Apache-2.0 WITH (LLVM-exception)", "(Apache-2.0) WITH LLVM-exception",
    "Apache-2.0 WITH LLVM-exception LLVM-exception", "MIT and ISC",
    "MIT or ISC", "MIT, ISC", "MIT/ISC", "MIT;", "MIT\nGPL-2.0-only",
    # an exception used as a license, a license used as an exception,
    # WITH on a notice class
    "LLVM-exception", "Apache-2.0 WITH MIT", "MIT-style(no SPDX) WITH LLVM-exception",
    # GPL family and other copyleft, in every position
    "GPL-2.0-only", "GPL-2.0-or-later", "GPL-3.0-only", "LGPL-2.1-or-later",
    "AGPL-3.0-only", "GPL-2.0-only WITH Classpath-exception-2.0",
    "MIT OR GPL-2.0-or-later", "BSD-2-Clause AND (MIT OR GPL-3.0-only)",
    "GPL-family(no SPDX)", "MPL-2.0", "EPL-2.0", "CDDL-1.0",
    "Apache-2.0 WITH Classpath-exception-2.0",
    # unknown, misspelt, look-alike or placeholder
    "BSD-2-Clause-FreeBSD", "BSD-2-Clause-Patent", "bsd-2-clause", "mit",
    "MIT-0", "BSD-3-Clause-Clear", "Unlicense", "CC0-1.0",
    "LicenseRef-proprietary", "NOASSERTION", "NONE", "UNREVIEWED", "MISSING",
    "public-domain", "MIT-style", "Apache-2.0 WITH LLVM-exception-2",
]

# notice() must hand the gate the whole SPDX expression, never a prefix
# that happens to parse: a file's line -> what notice() must return.
NOTICE = {
    "/* SPDX-License-Identifier: BSD-2-Clause or GPL-2.0 */\n": "BSD-2-Clause or GPL-2.0",
    "/* SPDX-License-Identifier: MIT OR */\n": "MIT OR",
    "// SPDX-License-Identifier: GPL-2.0-only or MIT\n": "GPL-2.0-only or MIT",
    "# SPDX-License-Identifier: BSD-3-Clause OR GPL-2.0-only\n": "BSD-3-Clause OR GPL-2.0-only",
    "<!-- SPDX-License-Identifier: MIT -->\n": "MIT",
    " * SPDX-License-Identifier: BSD-2-Clause\n": "BSD-2-Clause",
}

failures = 0
import tempfile
for text, want in NOTICE.items():
    with tempfile.NamedTemporaryFile("w", suffix=".c", delete=False) as f:
        f.write(text)
    got = closure.notice(f.name)
    os.unlink(f.name)
    if got != want:
        failures += 1
        print(f"FAIL: notice of {text!r} is {got!r}, not {want!r}")
    elif want != "MIT" and want != "BSD-2-Clause" and not closure.gate(got, ALLOW):
        failures += 1
        print(f"FAIL: {got!r} should be rejected")
for e in PASS:
    r = closure.gate(e, ALLOW)
    if r:
        failures += 1
        print(f"FAIL: {e!r} should pass, got {r}")
for e in FAIL:
    if not closure.gate(e, ALLOW):
        failures += 1
        print(f"FAIL: {e!r} should be rejected")
print(f"{len(PASS)} pass cases, {len(FAIL)} reject cases, {len(NOTICE)} SPDX-line cases, {failures} failures")
sys.exit(1 if failures else 0)
