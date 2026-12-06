# SwiftSecp384k1 Fuzz Target

This standalone SwiftPM package exercises untrusted byte decoders across both
`RoasbeefSecp384k1` and `CallebtcSecp384k1` using LLVM `libFuzzer` +
AddressSanitizer (`-sanitize=fuzzer,address`).

Because it lives in a separate `Fuzz/` package, it adds zero targets or
dependencies to the root `SwiftSecp384k1` library manifest.

## Running on Linux (Swift 6.0+)

Apple's Xcode toolchain does not bundle `libFuzzer` for macOS; run the fuzzer
on Linux (or inside the official `swift:6.0-noble` Docker image):

```sh
mkdir -p Fuzz/.build Fuzz/corpus
find Sources -name '*.swift' -print0 | sort -z | xargs -0 \
  swiftc -O -whole-module-optimization -parse-as-library \
  -sanitize=fuzzer,address -warnings-as-errors \
  -module-name SwiftSecp384k1 \
  -emit-module -emit-module-path Fuzz/.build/SwiftSecp384k1.swiftmodule \
  -emit-object -o Fuzz/.build/SwiftSecp384k1.o
swiftc -O -parse-as-library -sanitize=fuzzer,address -warnings-as-errors \
  -I Fuzz/.build \
  Fuzz/Sources/SwiftSecp384k1Fuzz/FuzzTarget.swift \
  Fuzz/.build/SwiftSecp384k1.o \
  -o Fuzz/.build/SwiftSecp384k1Fuzz
Fuzz/.build/SwiftSecp384k1Fuzz -max_total_time=45 -max_len=8192 Fuzz/corpus Fuzz/seeds
```

All seeds under `Fuzz/seeds/` are synthetic boundary inputs (covering both
`RoasbeefSecp384k1` and `CallebtcSecp384k1`, including the cross-curve `x = 4`
collision input) containing no real keys or sensitive material.
