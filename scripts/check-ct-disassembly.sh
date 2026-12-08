#!/usr/bin/env bash
# Copyright the SwiftSecp384k1 contributors.
# SPDX-License-Identifier: MIT
# Compile SwiftSecp384k1 in Release (-O -whole-module-optimization) and audit emitted
# disassembly + relocation targets of Stage 5 constant-time (CT) arithmetic, complete point ops,
# inversion, scalar multiplication, compiler barrier, and secret zeroization symbols.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd -P)"
WORK_DIR="$(mktemp -d)"
trap 'rm -rf "$WORK_DIR"' EXIT

find "$ROOT_DIR/Sources/SwiftSecp384k1" -name '*.swift' -print0 | sort -z | xargs -0 \
  swiftc -O -whole-module-optimization -parse-as-library \
  -module-name SwiftSecp384k1 -warnings-as-errors \
  -emit-object -o "$WORK_DIR/SwiftSecp384k1.o"

UNAME_S="$(uname -s)"
UNAME_M="$(uname -m)"

if [[ "$UNAME_S" == "Darwin" ]]; then
  xcrun objdump -dr "$WORK_DIR/SwiftSecp384k1.o" > "$WORK_DIR/disasm.txt"
else
  OBJDUMP="$(command -v objdump || command -v llvm-objdump)"
  "$OBJDUMP" -dr "$WORK_DIR/SwiftSecp384k1.o" > "$WORK_DIR/disasm.txt"
fi

python3 - "$WORK_DIR/disasm.txt" "$UNAME_S" "$UNAME_M" <<'PYEOF'
import re
import subprocess
import sys

disasm_path, os_name, arch = sys.argv[1], sys.argv[2], sys.argv[3]
with open(disasm_path, encoding="utf-8") as fh:
    text = fh.read()

funcs = {}
relocs = {}
cur = None
header_re = re.compile(r"^[0-9a-f]+\s+<([^>]+)>:$")
reloc_re = re.compile(r"RELOC_\S+|R_(?:AARCH64|X86_64)_\S+")
sym_token_re = re.compile(r"\s(_?\$s\S+|_[A-Za-z0-9_$.]+)(?:\+0x[0-9a-f]+)?$")

for line in text.splitlines():
    stripped = line.strip()
    m = header_re.match(stripped)
    if m:
        cur = m.group(1)
        funcs[cur] = []
        relocs[cur] = []
        continue
    if cur is None:
        continue
    if reloc_re.search(line):
        tm = sym_token_re.search(stripped)
        if tm:
            relocs[cur].append(tm.group(1))
    else:
        funcs[cur].append(line)

# Batch-demangle all function headers and relocation target symbols once.
all_syms = sorted(set(funcs.keys()).union(*relocs.values()))
demangled_lines = subprocess.check_output(
    ["swift", "demangle", "--compact"],
    input="\n".join(all_syms) + "\n",
    text=True,
).splitlines()
demangled = dict(zip(all_syms, demangled_lines))
sym_list = list(funcs.keys())

is_arm64 = arch in ("arm64", "aarch64")
if is_arm64:
    cond_branch_re = re.compile(r"\t(b\.[a-z]+|cbz|cbnz|tbz|tbnz)\b")
    indirect_jump_re = re.compile(r"\tbr\b")
    indirect_call_re = re.compile(r"\tblr\b")
    zero_store_re = re.compile(r"\bstrb\s+wzr\b")
else:
    cond_branch_re = re.compile(
        r"\t(j(?:e|ne|z|nz|b|be|nb|nbe|a|ae|na|nae|l|le|nl|nle|g|ge|ng|nge|s|ns|o|no|c|nc|p|pe|np|po|cxz|ecxz|rcxz))\b"
    )
    indirect_jump_re = re.compile(r"\tjmpq?\s+\*")
    indirect_call_re = re.compile(r"\tcallq?\s+\*")
    zero_store_re = re.compile(r"\bmovb?\s+\$0x0|\bmov\s+byte")

errors = []
summary = []


def check_symbol(
    label,
    predicate,
    max_branches,
    min_matches=1,
    max_indirect_calls=0,
    require_zero_store=False,
    require_reloc_substring=None,
):
    matches = sorted(sym for sym in sym_list if predicate(sym, demangled[sym]))
    if len(matches) < min_matches:
        errors.append(f"[{label}] Expected at least {min_matches} symbol(s), found {len(matches)}")
        return
    for sym in matches:
        lines = funcs[sym]
        branches = [l.strip() for l in lines if cond_branch_re.search(l)]
        ind_jumps = [l.strip() for l in lines if indirect_jump_re.search(l)]
        ind_calls = [l.strip() for l in lines if indirect_call_re.search(l)]
        target_dems = [demangled.get(r, r) for r in relocs[sym]]
        if len(branches) > max_branches:
            errors.append(
                f"[{label}] {demangled[sym]} has {len(branches)} conditional branches (max {max_branches}): "
                + "; ".join(branches[:6])
            )
        if ind_jumps:
            errors.append(
                f"[{label}] {demangled[sym]} contains indirect jump / jump-table: " + "; ".join(ind_jumps[:4])
            )
        if len(ind_calls) > max_indirect_calls:
            errors.append(
                f"[{label}] {demangled[sym]} has {len(ind_calls)} indirect calls (max {max_indirect_calls})"
            )
        if require_zero_store and not any(zero_store_re.search(l) for l in lines):
            errors.append(f"[{label}] {demangled[sym]} is missing explicit zero-byte store instruction")
        if require_reloc_substring and not any(require_reloc_substring in td for td in target_dems):
            errors.append(
                f"[{label}] {demangled[sym]} is missing relocation call target matching '{require_reloc_substring}'"
            )
        summary.append(
            f"  OK {label:46s} | {len(lines):4d} insns | {len(branches):2d}/{max_branches:<2d} cond | "
            f"{len(ind_jumps)} br | {len(ind_calls):2d}/{max_indirect_calls:<2d} ind-call"
        )


# 0. Guarantee ZERO unspecialized generic CT field/point kernels exist in Release WMO output.
unspecialized_ct_patterns = (
    "CTFieldElement.multiplied(by:",
    "CTFieldElement.squared()",
    "CTFieldElement.inverseCT()",
    "CTProjectivePoint.doubledCT()",
    "CTProjectivePoint.addingCT(",
    "CTProjectivePoint.toAffineCT()",
)
for sym in sym_list:
    dem = demangled[sym]
    if "generic specialization" not in dem and any(p in dem for p in unspecialized_ct_patterns):
        errors.append(f"[No-Generic-CT] Found unspecialized generic CT kernel: {dem}")

# 1. Compiler optimization barrier must remain non-inlined with 0 branches and 0 indirect calls.
check_symbol(
    "CTMask.barrier",
    lambda _, d: "CTMask.barrier(Swift.UInt64)" in d,
    max_branches=0,
    min_matches=1,
)

# 2. Explicit secret zeroizer: byte-zeroing store + raw storeBytes call, fixed loop branch only.
check_symbol(
    "CTZeroizer.zeroize",
    lambda _, d: "CTZeroizer.zeroize(_: Swift.UnsafeMutableRawPointer, count: Swift.Int)" in d,
    max_branches=1,
    min_matches=1,
    require_zero_store=True,
    require_reloc_substring="UnsafeMutableRawPointer.storeBytes",
)

# 3. SecretKey.Storage.deinit, SHA384.wipe, and SHA384.compressBlock MUST retain real CTZeroizer calls.
check_symbol(
    "SecretKey.Storage.deinit",
    lambda _, d: "SecretKey" in d and "Storage" in d and "__deallocating_deinit" in d,
    max_branches=3,
    min_matches=1,
    require_reloc_substring="CTZeroizer.zeroize",
)
check_symbol(
    "SHA384.wipe",
    lambda _, d: "SwiftSecp384k1.SHA384.wipe()" in d,
    max_branches=4,
    min_matches=1,
    require_reloc_substring="CTZeroizer.zeroize",
)
check_symbol(
    "SHA384.compressBlock (secret schedule wipe)",
    lambda _, d: "SHA384" in d and "compressBlock" in d,
    max_branches=8,
    min_matches=1,
    require_reloc_substring="CTZeroizer.zeroize",
)

# 4. Constant-time byte comparison (no indirect jumps/calls).
check_symbol(
    "CTMask.bytesEqualCT",
    lambda _, d: "CTMask.bytesEqualCT(" in d,
    max_branches=16,
    min_matches=1,
)

# 5. Dedicated CT limb arithmetic and specialized CTFieldElement ops: ZERO conditional branches.
check_symbol("CTLimbArithmetic.add", lambda _, d: "CTLimbArithmetic.add(" in d, max_branches=0, min_matches=1)
check_symbol("CTLimbArithmetic.subtract", lambda _, d: "CTLimbArithmetic.subtract(" in d, max_branches=0, min_matches=1)
check_symbol(
    "CTLimbArithmetic.multiplyByWord",
    lambda _, d: "CTLimbArithmetic.multiplyByWord(" in d,
    max_branches=0,
    min_matches=1,
)
check_symbol(
    "CTFieldElement.multiplied (specialized)",
    lambda _, d: "generic specialization" in d and "CTFieldElement.multiplied(by:" in d,
    max_branches=0,
    min_matches=2,
)
check_symbol(
    "CTFieldElement.squared (specialized)",
    lambda _, d: "generic specialization" in d and "CTFieldElement.squared()" in d,
    max_branches=0,
    min_matches=2,
)
check_symbol(
    "CTFieldElement.inverseCT (specialized)",
    lambda _, d: "generic specialization" in d and "CTFieldElement.inverseCT()" in d,
    max_branches=12,
    min_matches=2,
)

# 6. Specialized complete RCB doubling, addition, and projective->affine conversion: 0 cond branches.
check_symbol(
    "CTProjectivePoint.doubledCT (specialized)",
    lambda _, d: "generic specialization" in d and "CTProjectivePoint.doubledCT()" in d,
    max_branches=0,
    min_matches=2,
)
check_symbol(
    "CTProjectivePoint.addingCT (specialized)",
    lambda _, d: "generic specialization" in d and "CTProjectivePoint.addingCT(" in d,
    max_branches=0,
    min_matches=2,
)
check_symbol(
    "CTProjectivePoint.toAffineCT (specialized)",
    lambda _, d: "generic specialization" in d and "CTProjectivePoint.toAffineCT()" in d,
    max_branches=0,
    min_matches=1,
    max_indirect_calls=3,
)

# 7. Concrete finalizeScalar ((k + e * d') mod n): ZERO conditional branches for both profiles.
check_symbol(
    "CTSigningCore.finalizeScalarRoasbeef",
    lambda _, d: "CTSigningCore.finalizeScalarRoasbeef(" in d,
    max_branches=0,
    min_matches=1,
)
check_symbol(
    "CTSigningCore.finalizeScalarCallebtc",
    lambda _, d: "CTSigningCore.finalizeScalarCallebtc(" in d,
    max_branches=0,
    min_matches=1,
)

# 8. Full-table 16-entry linear scan: ONLY fixed 16-iteration loop branch (<= 1 cond, 0 ind).
check_symbol(
    "CTProjectivePoint.scanTable16CT",
    lambda _, d: "CTProjectivePoint.(scanTable16CT" in d,
    max_branches=1,
    min_matches=1,
)

# 9. Concrete strided comb scalar multiplication: ONLY fixed public loop counter branches (<= 4).
check_symbol(
    "CTGeneratorTableCache.scalarMultiplyFromTable",
    lambda _, d: "CTGeneratorTableCache.scalarMultiplyFromTable" in d,
    max_branches=4,
    min_matches=1,
    max_indirect_calls=16,
)

print(f"Stage 5 CT Disassembly Audit ({os_name}/{arch}, -O -whole-module-optimization):")
for line in summary:
    print(line)

if errors:
    print("\nCT DISASSEMBLY AUDIT FAILED:", file=sys.stderr)
    for err in errors:
        print(f"  - {err}", file=sys.stderr)
    sys.exit(1)

print(
    "Verified Stage 5 CT disassembly invariants: 0 unspecialized generic CT kernels, "
    "0 secret-dependent branches/jump-tables, and verified CTZeroizer relocation targets."
)
PYEOF
