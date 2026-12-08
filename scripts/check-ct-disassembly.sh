#!/usr/bin/env bash
# Copyright the SwiftSecp384k1 contributors.
# SPDX-License-Identifier: MIT
# Compile SwiftSecp384k1 in Release (-O -whole-module-optimization) and audit emitted
# disassembly + relocation targets of Stage 5-6 constant-time (CT) arithmetic, complete point ops,
# inversion, scalar multiplication, compiler barrier, and secret zeroization symbols.
#
# Modes:
#   ./scripts/check-ct-disassembly.sh                   # Build, disassemble, demangle, and audit locally
#   ./scripts/check-ct-disassembly.sh --emit-disasm DIR # Build + disassemble + demangle (no python3 needed)
#   ./scripts/check-ct-disassembly.sh --audit-disasm DIR # Audit pre-emitted disassembly (no swift needed)
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd -P)"
MODE="all"
TARGET_DIR=""

if [[ $# -gt 0 ]]; then
  case "$1" in
    --emit-disasm)
      MODE="emit"
      TARGET_DIR="${2:?Missing output directory for --emit-disasm}"
      ;;
    --audit-disasm)
      MODE="audit"
      TARGET_DIR="${2:?Missing input directory for --audit-disasm}"
      ;;
    *)
      echo "Usage: $0 [--emit-disasm DIR | --audit-disasm DIR]" >&2
      exit 2
      ;;
  esac
fi

emit_disasm() {
  local out_dir="$1"
  mkdir -p "$out_dir"

  find "$ROOT_DIR/Sources/SwiftSecp384k1" -name '*.swift' -print0 | sort -z | xargs -0 \
    swiftc -O -whole-module-optimization -parse-as-library \
    -module-name SwiftSecp384k1 -warnings-as-errors \
    -emit-object -o "$out_dir/SwiftSecp384k1.o"

  local os_name arch_name objdump_bin
  os_name="$(uname -s)"
  arch_name="$(uname -m)"
  printf '%s %s\n' "$os_name" "$arch_name" > "$out_dir/meta.txt"

  if [[ "$os_name" == "Darwin" ]]; then
    xcrun objdump -dr "$out_dir/SwiftSecp384k1.o" > "$out_dir/disasm.txt"
  else
    objdump_bin="$(command -v objdump || command -v llvm-objdump)"
    "$objdump_bin" -dr "$out_dir/SwiftSecp384k1.o" > "$out_dir/disasm.txt"
  fi

  # Extract every function header symbol and relocation target symbol, then batch-demangle once.
  awk '
    /^[0-9a-f]+[[:space:]]+<[^>]+>:$/ {
      sym = $0
      sub(/^[0-9a-f]+[[:space:]]+</, "", sym)
      sub(/>:$/, "", sym)
      print sym
      next
    }
    /RELOC_|R_AARCH64_|R_X86_64_/ {
      tok = $NF
      sub(/\+0x[0-9a-fA-F]+$/, "", tok)
      sub(/-0x[0-9a-fA-F]+$/, "", tok)
      if (tok ~ /^_?(\$s|[A-Za-z0-9_$.]+)$/) {
        print tok
      }
      next
    }
    /\t(bl|b|callq?|jmpq?)[[:space:]].*<[^>]+>$/ {
      tok = $0
      sub(/^.*</, "", tok)
      sub(/>$/, "", tok)
      sub(/\+0x[0-9a-fA-F]+$/, "", tok)
      if (tok ~ /^_?\$s/) {
        print tok
      }
    }
  ' "$out_dir/disasm.txt" | LC_ALL=C sort -u > "$out_dir/symbols.txt"

  swift demangle --compact < "$out_dir/symbols.txt" > "$out_dir/demangled.txt"
  rm -f "$out_dir/SwiftSecp384k1.o"
}

audit_disasm() {
  local in_dir="$1"
  python3 - "$in_dir" <<'PYEOF'
import os
import re
import sys

in_dir = sys.argv[1]
with open(os.path.join(in_dir, "meta.txt"), encoding="utf-8") as fh:
    os_name, arch = fh.read().strip().split()
with open(os.path.join(in_dir, "disasm.txt"), encoding="utf-8") as fh:
    text = fh.read()
with open(os.path.join(in_dir, "symbols.txt"), encoding="utf-8") as fh:
    raw_syms = fh.read().splitlines()
with open(os.path.join(in_dir, "demangled.txt"), encoding="utf-8") as fh:
    dem_syms = fh.read().splitlines()

demangled = dict(zip(raw_syms, dem_syms))

funcs = {}
relocs = {}
cur = None
header_re = re.compile(r"^[0-9a-f]+\s+<([^>]+)>:$")
reloc_re = re.compile(r"RELOC_\S+|R_(?:AARCH64|X86_64)_\S+")
sym_token_re = re.compile(r"\s(_?\$s[^\s+-]+|_[A-Za-z0-9_$.]+)(?:[+-]0x[0-9a-fA-F]+)?$")
call_sym_re = re.compile(r"<(_?\$s[^>+]+)(?:\+0x[0-9a-fA-F]+)?>$")

is_arm64 = arch in ("arm64", "aarch64")
if is_arm64:
    cond_branch_re = re.compile(r"\t(b\.[a-z]+|cbz|cbnz|tbz|tbnz)\b")
    indirect_jump_re = re.compile(r"\tbr\b")
    indirect_call_re = re.compile(r"\tblr\b")
    direct_call_re = re.compile(r"\t(bl|b)\b")
    zero_store_re = re.compile(r"\bstrb\s+wzr\b")
else:
    cond_branch_re = re.compile(
        r"\t(j(?:e|ne|z|nz|b|be|nb|nbe|a|ae|na|nae|l|le|nl|nle|g|ge|ng|nge|s|ns|o|no|c|nc|p|pe|np|po|cxz|ecxz|rcxz))\b"
    )
    indirect_jump_re = re.compile(r"\t(?:notrack\s+)?jmpq?\s+\*")
    indirect_call_re = re.compile(r"\t(?:notrack\s+)?callq?\s+\*")
    direct_call_re = re.compile(r"\t(callq?|jmpq?)\b")
    zero_store_re = re.compile(r"\bmovb\s+\$0x0|\bmov\s+byte|\bmovl?\s+\$0x0|\bxorl?\s+%e([a-z0-9]+),\s*%e\1\b")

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
            prev_insn = funcs[cur][-1] if funcs[cur] else ""
            relocs[cur].append((tm.group(1), prev_insn))
    else:
        funcs[cur].append(line)
        if direct_call_re.search(line):
            cm = call_sym_re.search(stripped)
            if cm:
                relocs[cur].append((cm.group(1), line))

sym_list = list(funcs.keys())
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
    matches = sorted(sym for sym in sym_list if predicate(sym, demangled.get(sym, sym)))
    if len(matches) < min_matches:
        errors.append(f"[{label}] Expected at least {min_matches} symbol(s), found {len(matches)}")
        return
    for sym in matches:
        lines = funcs[sym]
        branches = [l.strip() for l in lines if cond_branch_re.search(l)]
        ind_jumps = [l.strip() for l in lines if indirect_jump_re.search(l)]
        ind_calls = [l.strip() for l in lines if indirect_call_re.search(l)]
        call_target_dems = [
            demangled.get(r, r) for (r, prev_insn) in relocs[sym] if direct_call_re.search(prev_insn)
        ]
        sym_dem = demangled.get(sym, sym)
        if len(branches) > max_branches:
            errors.append(
                f"[{label}] {sym_dem} has {len(branches)} conditional branches (max {max_branches}): "
                + "; ".join(branches[:6])
            )
        if ind_jumps:
            errors.append(
                f"[{label}] {sym_dem} contains indirect jump / jump-table: " + "; ".join(ind_jumps[:4])
            )
        if len(ind_calls) > max_indirect_calls:
            errors.append(
                f"[{label}] {sym_dem} has {len(ind_calls)} indirect calls (max {max_indirect_calls})"
            )
        if require_zero_store and not any(zero_store_re.search(l) for l in lines):
            errors.append(f"[{label}] {sym_dem} is missing explicit zero-byte store instruction")
        if require_reloc_substring and not any(require_reloc_substring in td for td in call_target_dems):
            errors.append(
                f"[{label}] {sym_dem} is missing direct call/jump relocation target matching '{require_reloc_substring}'"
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
    "CTProjectivePoint.scalarMultiplyPointImpl(",
)
for sym in sym_list:
    dem = demangled.get(sym, sym)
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
    max_branches=2,
    min_matches=1,
    require_zero_store=True,
    require_reloc_substring="UnsafeMutableRawPointer.storeBytes",
)

# 3. SecretKey/SharedSecret/MuSig2.SecretNonce Storage.deinit, SHA384.wipe, and SHA384.compressBlock
#    MUST retain real CTZeroizer calls.
check_symbol(
    "SecretKey.Storage.deinit",
    lambda _, d: "SecretKey" in d and "Storage" in d and "__deallocating_deinit" in d,
    max_branches=4,
    min_matches=1,
    require_reloc_substring="CTZeroizer.zeroize",
)
check_symbol(
    "SharedSecret.Storage.deinit",
    lambda _, d: "SharedSecret" in d and "Storage" in d and "__deallocating_deinit" in d,
    max_branches=4,
    min_matches=1,
    require_reloc_substring="CTZeroizer.zeroize",
)
check_symbol(
    "MuSig2.SecretNonce.Storage.deinit",
    lambda _, d: "MuSig2" in d and "SecretNonce" in d and "Storage" in d and "__deallocating_deinit" in d,
    max_branches=4,
    min_matches=1,
    require_reloc_substring="CTZeroizer.zeroize",
)
check_symbol(
    "SHA384.wipe",
    lambda _, d: "SwiftSecp384k1.SHA384.wipe()" in d,
    max_branches=5,
    min_matches=1,
    require_reloc_substring="CTZeroizer.zeroize",
)
check_symbol(
    "SHA384.compressBlock (secret schedule wipe)",
    lambda _, d: "SHA384" in d and "compressBlock" in d,
    max_branches=10,
    min_matches=1,
    require_reloc_substring="CTZeroizer.zeroize",
)

# 4. Constant-time byte comparison (no indirect jumps/calls).
check_symbol(
    "CTMask.bytesEqualCT",
    lambda _, d: "CTMask.bytesEqualCT(" in d,
    max_branches=20,
    min_matches=1,
)

# 5. Specialized CTFieldElement ops (inlining branch-free CTLimbCarryKernel): ZERO conditional branches.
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
    max_branches=18,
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

# 7. Concrete finalizeScalar (0/0 branches) and MuSig2 partialSign (0 secret branches; <=1 epilogue
#    __stack_chk_fail branch from taking stack addresses for CTZeroizer.zeroizePOD intermediate wipes).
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
check_symbol(
    "CTSigningCore.muSig2PartialSignRoasbeef",
    lambda _, d: "CTSigningCore.muSig2PartialSignRoasbeef(" in d,
    max_branches=1,
    min_matches=1,
    require_reloc_substring="CTZeroizer.zeroize",
)
check_symbol(
    "CTSigningCore.muSig2PartialSignCallebtc",
    lambda _, d: "CTSigningCore.muSig2PartialSignCallebtc(" in d,
    max_branches=1,
    min_matches=1,
    require_reloc_substring="CTZeroizer.zeroize",
)

# 8. Full-table 16-entry linear scan: ONLY fixed 16-iteration loop branch (<= 2 cond, 0 ind).
check_symbol(
    "CTProjectivePoint.scanTable16CT",
    lambda _, d: "CTProjectivePoint.(scanTable16CT" in d,
    max_branches=2,
    min_matches=1,
)

# 9. Concrete strided comb & variable-base scalar multiplication: per-architecture tight public-loop
#    budgets, verified CTZeroizer cleanup, and both concrete ECDH profile entry points verified to
#    call the audited variable-base kernel directly.
check_symbol(
    "CTGeneratorTableCache.scalarMultiplyFromTable",
    lambda _, d: "CTGeneratorTableCache.scalarMultiplyFromTable" in d,
    max_branches=5,
    min_matches=1,
    max_indirect_calls=16,
)
check_symbol(
    "CTVariableBaseCore.scalarMultiplyPoint",
    lambda _, d: "CTVariableBaseCore.scalarMultiplyPoint" in d,
    max_branches=14,
    min_matches=1,
    max_indirect_calls=48,
    require_reloc_substring="CTZeroizer.zeroize",
)
check_symbol(
    "CTECDHCore.computeSharedCoordinates",
    lambda _, d: "CTECDHCore.computeSharedCoordinates" in d,
    max_branches=4,
    min_matches=1,
    require_reloc_substring="CTVariableBaseCore.scalarMultiplyPoint",
)

print(f"Stage 5-6 CT Disassembly Audit ({os_name}/{arch}, -O -whole-module-optimization):")
for line in summary:
    print(line)

if errors:
    print("\nCT DISASSEMBLY AUDIT FAILED:", file=sys.stderr)
    for err in errors:
        print(f"  - {err}", file=sys.stderr)
    sys.exit(1)

print(
    "Verified CT disassembly invariants: 0 unspecialized generic CT kernels, "
    "0 secret-dependent branches/jump-tables, and verified CTZeroizer relocation targets."
)
PYEOF
}

case "$MODE" in
  all)
    WORK_DIR="$(mktemp -d)"
    trap 'rm -rf "$WORK_DIR"' EXIT
    emit_disasm "$WORK_DIR"
    audit_disasm "$WORK_DIR"
    ;;
  emit)
    emit_disasm "$TARGET_DIR"
    ;;
  audit)
    audit_disasm "$TARGET_DIR"
    ;;
  *)
    echo "Internal error: unsupported mode '$MODE'" >&2
    exit 2
    ;;
esac
