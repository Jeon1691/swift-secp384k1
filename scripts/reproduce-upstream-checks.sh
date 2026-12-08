#!/usr/bin/env bash
# Copyright the SwiftSecp384k1 contributors.
# SPDX-License-Identifier: MIT
# Reproduce upstream verification checks and black-box Schnorr cross-validation against
# Roasbeef/secp384k1 (b6cb651) and callebtc/secp384k1 (5ec1579) in isolated temporary
# directories without vendoring upstream code or Go-derived vectors into this repository.
#
# Usage:
#   ./scripts/reproduce-upstream-checks.sh           # Run upstream checks + Schnorr cross-validation
#   ./scripts/reproduce-upstream-checks.sh --roasbeef
#   ./scripts/reproduce-upstream-checks.sh --callebtc
#   ./scripts/reproduce-upstream-checks.sh --schnorr
set -euo pipefail

MODE="${1:---all}"
ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd -P)"

ROASBEEF_URL="https://github.com/Roasbeef/secp384k1.git"
ROASBEEF_COMMIT="b6cb6510c1d1a0613d27fbaf805a49e9012e4cb8"

CALLEBTC_URL="https://github.com/callebtc/secp384k1.git"
CALLEBTC_COMMIT="5ec157929d09afa74906572a656eaaa05d9553a0"

WORK_DIR="$(mktemp -d)"
trap 'rm -rf "$WORK_DIR"' EXIT

clone_roasbeef() {
  if [[ ! -d "$WORK_DIR/roasbeef" ]]; then
    echo "=== [Roasbeef/secp384k1] Cloning $ROASBEEF_COMMIT ==="
    git clone --quiet --filter=blob:none --no-checkout "$ROASBEEF_URL" "$WORK_DIR/roasbeef"
    git -C "$WORK_DIR/roasbeef" checkout --quiet "$ROASBEEF_COMMIT"
  fi
}

clone_callebtc() {
  if [[ ! -d "$WORK_DIR/callebtc" ]]; then
    echo "=== [callebtc/secp384k1] Cloning $CALLEBTC_COMMIT ==="
    git clone --quiet --filter=blob:none --no-checkout "$CALLEBTC_URL" "$WORK_DIR/callebtc"
    git -C "$WORK_DIR/callebtc" checkout --quiet "$CALLEBTC_COMMIT"
  fi
}

run_roasbeef() {
  clone_roasbeef
  (
    cd "$WORK_DIR/roasbeef"
    go version
    echo "--- go run ./cmd/k384 verify ---"
    go run ./cmd/k384 verify
    echo "--- go run ./cmd/k384 params -c 225114369 -b 7 ---"
    go run ./cmd/k384 params -c 225114369 -b 7
    echo "--- go test ./... ---"
    go test ./...
    if command -v gp >/dev/null 2>&1; then
      echo "--- gp -fq verify.gp ---"
      gp --version | head -n 3
      gp -fq verify.gp
    else
      echo "--- gp -fq verify.gp ---"
      echo "SKIPPED: PARI/GP ('gp') is not installed (install via 'brew install pari' or 'apt install pari-gp')."
    fi
  )
}

run_callebtc() {
  clone_callebtc
  (
    cd "$WORK_DIR/callebtc"
    python3 --version
    echo "--- python3 tools/verify_secp384k1_certs.py ---"
    python3 tools/verify_secp384k1_certs.py
    if command -v cmake >/dev/null 2>&1; then
      echo "--- cmake build + ctest (optional C reference check) ---"
      cmake -B build -DSECP384K1_ENABLE_MODULE_SCHNORRSIG=ON -DSECP384K1_ENABLE_MODULE_EXTRAKEYS=ON -DSECP384K1_BUILD_BENCHMARK=OFF
      cmake --build build --parallel
      ctest --test-dir build --output-on-failure --no-tests=error -R "noverify_tests"
    else
      echo "--- cmake build ---"
      echo "SKIPPED: cmake not installed."
    fi
  )
}

run_schnorr_xval() {
  clone_roasbeef
  clone_callebtc

  echo "=== [3-Way Schnorr Cross-Validation: Roasbeef Go + callebtc MIT C + SwiftSecp384k1] ==="
  mkdir -p "$WORK_DIR/go_xval"
  cat > "$WORK_DIR/go_xval/go.mod" <<EOF
module xval

go 1.24

require github.com/Roasbeef/secp384k1 v0.0.0

replace github.com/Roasbeef/secp384k1 => $WORK_DIR/roasbeef
EOF

  cat > "$WORK_DIR/go_xval/main.go" <<'EOF'
package main

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"

	secp "github.com/Roasbeef/secp384k1"
)

type Vector struct {
	Label      string `json:"label"`
	PublicKey  string `json:"publicKey"`
	MessageHex string `json:"messageHex"`
	Signature  string `json:"signature"`
	Expected   bool   `json:"expected"`
}

type Fixture struct {
	Valid   []Vector `json:"validSignatures"`
	Invalid []Vector `json:"invalidSignatures"`
}

func verifyGo(v Vector) bool {
	pkBytes, err := hex.DecodeString(v.PublicKey)
	if err != nil || len(pkBytes) != secp.PublicKeySize {
		return false
	}
	msgBytes, err := hex.DecodeString(v.MessageHex)
	if err != nil {
		return false
	}
	sigBytes, err := hex.DecodeString(v.Signature)
	if err != nil || len(sigBytes) != secp.SignatureSize {
		return false
	}
	var pkArr [48]byte
	copy(pkArr[:], pkBytes)
	pub, err := secp.ParsePublicKey(&pkArr)
	if err != nil {
		return false
	}
	var sigArr [96]byte
	copy(sigArr[:], sigBytes)
	return pub.Verify(msgBytes, &sigArr)
}

func main() {
	data, err := os.ReadFile(os.Args[1])
	if err != nil {
		panic(err)
	}
	var fix Fixture
	if err := json.Unmarshal(data, &fix); err != nil {
		panic(err)
	}
	checked := 0
	for _, v := range append(fix.Valid, fix.Invalid...) {
		got := verifyGo(v)
		if got != v.Expected {
			fmt.Fprintf(os.Stderr, "MISMATCH on %s: expected=%v got=%v\n", v.Label, v.Expected, got)
			os.Exit(1)
		}
		checked++
	}
	fmt.Printf("Go Roasbeef@b6cb651 verified %d/%d stage3-roasbeef.json vectors.\n", checked, checked)

	type Fresh struct {
		Label      string `json:"label"`
		SecretKey  string `json:"secretKey"`
		AuxHex     string `json:"auxHex"`
		PublicKey  string `json:"publicKey"`
		MessageHex string `json:"messageHex"`
		Signature  string `json:"signature"`
	}
	var fresh []Fresh
	msgs := [][]byte{{}, []byte("abc"), make([]byte, 47), make([]byte, 64), make([]byte, 128)}
	for i := range msgs[2] { msgs[2][i] = byte((i*5 + 1) & 0xff) }
	for i := range msgs[3] { msgs[3][i] = byte((i*7 + 3) & 0xff) }
	for i := range msgs[4] { msgs[4][i] = byte((i*13 + 9) & 0xff) }
	for idx, msg := range msgs {
		var sk [48]byte
		sk[47] = byte(idx + 1)
		if idx > 1 { sk[0] = 0x5a; sk[23] = byte(0x10 + idx) }
		priv, err := secp.NewPrivateKey(&sk)
		if err != nil { panic(err) }
		var aux [48]byte
		aux[0] = byte(idx)
		var sig [96]byte
		if idx == 0 {
			sig = priv.Sign(msg, nil)
		} else {
			sig = priv.Sign(msg, &aux)
		}
		pk := priv.PublicKey().Bytes()
		if !priv.PublicKey().Verify(msg, &sig) { panic("go self-verify failed") }
		fresh = append(fresh, Fresh{
			Label:      fmt.Sprintf("go-fresh-%d", idx),
			SecretKey:  hex.EncodeToString(sk[:]),
			AuxHex:     hex.EncodeToString(aux[:]),
			PublicKey:  hex.EncodeToString(pk[:]),
			MessageHex: hex.EncodeToString(msg),
			Signature:  hex.EncodeToString(sig[:]),
		})
	}
	outBytes, _ := json.Marshal(fresh)
	if err := os.WriteFile(os.Args[2], outBytes, 0600); err != nil { panic(err) }
}
EOF
  (cd "$WORK_DIR/go_xval" && go run . "$ROOT_DIR/Tests/SwiftSecp384k1Tests/Vectors/stage3-roasbeef.json" "$WORK_DIR/go-fresh.json")

  cmake -S "$WORK_DIR/callebtc" -B "$WORK_DIR/callebtc-build" \
    -DSECP384K1_ENABLE_MODULE_SCHNORRSIG=ON \
    -DSECP384K1_ENABLE_MODULE_EXTRAKEYS=ON \
    -DSECP384K1_ENABLE_MODULE_ECDH=ON \
    -DSECP384K1_ENABLE_MODULE_MUSIG=ON \
    -DSECP384K1_BUILD_TESTS=OFF \
    -DSECP384K1_BUILD_EXHAUSTIVE_TESTS=OFF \
    -DSECP384K1_BUILD_BENCHMARK=OFF \
    -DCMAKE_BUILD_TYPE=Release >/dev/null
  cmake --build "$WORK_DIR/callebtc-build" --target secp384k1 --parallel >/dev/null

  cat > "$WORK_DIR/callebtc_xval.c" <<'EOF'
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "secp384k1.h"
#include "secp384k1_ecdh.h"
#include "secp384k1_extrakeys.h"
#include "secp384k1_musig.h"
#include "secp384k1_schnorrsig.h"

static int hexval(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static int decode_hex(const char *hex, unsigned char *out, size_t max_len, size_t *out_len) {
    size_t n = strlen(hex);
    if (n % 2 != 0 || n / 2 > max_len) return 0;
    for (size_t i = 0; i < n / 2; i++) {
        int hi = hexval(hex[2 * i]), lo = hexval(hex[2 * i + 1]);
        if (hi < 0 || lo < 0) return 0;
        out[i] = (unsigned char)((hi << 4) | lo);
    }
    *out_len = n / 2;
    return 1;
}

static void print_hex(FILE *f, const unsigned char *buf, size_t len) {
    for (size_t i = 0; i < len; i++) fprintf(f, "%02x", buf[i]);
}

int main(int argc, char **argv) {
    if (argc < 3) return 1;
    secp384k1_context *ctx = secp384k1_context_create(SECP384K1_CONTEXT_NONE);
    FILE *in = fopen(argv[1], "r");
    if (!in) { perror("fopen"); return 1; }
    char line[4096];
    int checked = 0;
    while (fgets(line, sizeof(line), in)) {
        char *label = strtok(line, "\t");
        char *pk_hex = strtok(NULL, "\t");
        char *msg_hex = strtok(NULL, "\t");
        char *sig_hex = strtok(NULL, "\t");
        char *exp_str = strtok(NULL, "\t\r\n");
        if (!label || !pk_hex || !msg_hex || !sig_hex || !exp_str) continue;
        if (strcmp(msg_hex, "-") == 0) msg_hex = "";
        if (strcmp(sig_hex, "-") == 0) sig_hex = "";
        unsigned char pk_raw[64], msg[1024], sig[128];
        size_t pk_len = 0, msg_len = 0, sig_len = 0;
        decode_hex(pk_hex, pk_raw, sizeof(pk_raw), &pk_len);
        decode_hex(msg_hex, msg, sizeof(msg), &msg_len);
        decode_hex(sig_hex, sig, sizeof(sig), &sig_len);
        int expected = atoi(exp_str), got = 0;
        if (pk_len == 48 && sig_len == 96) {
            secp384k1_xonly_pubkey xpk;
            if (secp384k1_xonly_pubkey_parse(ctx, &xpk, pk_raw)) {
                got = secp384k1_schnorrsig_verify(ctx, sig, msg, msg_len, &xpk);
            }
        }
        if (got != expected) {
            fprintf(stderr, "MISMATCH on %s: expected=%d got=%d\n", label, expected, got);
            return 1;
        }
        checked++;
    }
    fclose(in);
    printf("MIT C callebtc@5ec1579 verified %d/%d stage3-callebtc.json vectors.\n", checked, checked);

    FILE *out = fopen(argv[2], "w");
    const unsigned char msg0[] = "";
    const unsigned char msg1[] = "abc";
    unsigned char msg2[47], msg3[64], msg4[128];
    for (int i = 0; i < 47; i++) msg2[i] = (unsigned char)((i * 5 + 1) & 0xff);
    for (int i = 0; i < 64; i++) msg3[i] = (unsigned char)((i * 7 + 3) & 0xff);
    for (int i = 0; i < 128; i++) msg4[i] = (unsigned char)((i * 13 + 9) & 0xff);
    const unsigned char *msgs[5] = { msg0, msg1, msg2, msg3, msg4 };
    const size_t lens[5] = { 0, 3, 47, 64, 128 };
    for (int i = 0; i < 5; i++) {
        unsigned char sk[48] = {0};
        sk[47] = (unsigned char)(i + 1);
        if (i > 1) { sk[0] = 0x3c; sk[23] = (unsigned char)(0x20 + i); }
        secp384k1_keypair kp;
        secp384k1_xonly_pubkey xpk;
        unsigned char pk_ser[48], sig[96], aux[48] = {0};
        if (!secp384k1_keypair_create(ctx, &kp, sk)) return 2;
        if (!secp384k1_keypair_xonly_pub(ctx, &xpk, NULL, &kp)) return 3;
        if (!secp384k1_xonly_pubkey_serialize(ctx, pk_ser, &xpk)) return 4;
        if (i == 0) {
            if (!secp384k1_schnorrsig_sign_custom(ctx, sig, msgs[i], lens[i], &kp, NULL)) return 5;
        } else {
            aux[0] = (unsigned char)i;
            aux[47] = (unsigned char)(0xA0 + i);
            secp384k1_schnorrsig_extraparams ep = SECP384K1_SCHNORRSIG_EXTRAPARAMS_INIT;
            ep.ndata = aux;
            if (!secp384k1_schnorrsig_sign_custom(ctx, sig, msgs[i], lens[i], &kp, &ep)) return 5;
        }
        if (!secp384k1_schnorrsig_verify(ctx, sig, msgs[i], lens[i], &xpk)) return 6;
        fprintf(out, "c-fresh-%d\t", i);
        print_hex(out, sk, 48);
        fputc('\t', out);
        print_hex(out, aux, 48);
        fputc('\t', out);
        print_hex(out, pk_ser, 48);
        fputc('\t', out);
        if (lens[i] == 0) fputc('-', out); else print_hex(out, msgs[i], lens[i]);
        fputc('\t', out);
        print_hex(out, sig, 96);
        fputc('\n', out);
    }
    fclose(out);

    /* Stage 6: Emit ECDH + MuSig2 black-box reference tuples (argv[3]). */
    if (argc >= 4) {
        FILE *s6 = fopen(argv[3], "w");
        if (!s6) { perror("fopen stage6"); return 1; }
        unsigned char sks[3][48];
        secp384k1_pubkey pks[3];
        secp384k1_keypair kps[3];
        unsigned char pk_comp[3][49];
        unsigned char pk_uncomp[3][97];
        for (int i = 0; i < 3; i++) {
            memset(sks[i], 0, 48);
            sks[i][0] = (unsigned char)(0x11 + i * 0x22);
            sks[i][23] = (unsigned char)(0x70 + i);
            sks[i][47] = (unsigned char)(i + 1);
            if (!secp384k1_ec_pubkey_create(ctx, &pks[i], sks[i])) return 10;
            if (!secp384k1_keypair_create(ctx, &kps[i], sks[i])) return 11;
            size_t clen = 49, ulen = 97;
            if (!secp384k1_ec_pubkey_serialize(ctx, pk_comp[i], &clen, &pks[i], SECP384K1_EC_COMPRESSED) || clen != 49) return 12;
            if (!secp384k1_ec_pubkey_serialize(ctx, pk_uncomp[i], &ulen, &pks[i], SECP384K1_EC_UNCOMPRESSED) || ulen != 97) return 13;
            fprintf(s6, "PUBKEY\t%d\t", i);
            print_hex(s6, sks[i], 48); fputc('\t', s6);
            print_hex(s6, pk_comp[i], 49); fputc('\t', s6);
            print_hex(s6, pk_uncomp[i], 97); fputc('\n', s6);
        }
        /* ECDH pairs (0,1), (1,2), (2,0) */
        for (int i = 0; i < 3; i++) {
            int j = (i + 1) % 3;
            unsigned char sec_ab[48], sec_ba[48];
            if (!secp384k1_ecdh(ctx, sec_ab, &pks[j], sks[i], NULL, NULL)) return 14;
            if (!secp384k1_ecdh(ctx, sec_ba, &pks[i], sks[j], NULL, NULL)) return 15;
            if (memcmp(sec_ab, sec_ba, 48) != 0) return 16;
            fprintf(s6, "ECDH\t%d-%d\t", i, j);
            print_hex(s6, sks[i], 48); fputc('\t', s6);
            print_hex(s6, pk_comp[j], 49); fputc('\t', s6);
            print_hex(s6, sec_ab, 48); fputc('\n', s6);
        }

        /* MuSig2 scenarios: 0=2-of-2 untweaked full opts, 1=3-of-3 dup+plain+xonly tweaks, 2=2-of-2 all-same minimal opts */
        for (int scen = 0; scen < 3; scen++) {
            int n_signers = (scen == 1) ? 3 : 2;
            int idx_map[3] = { 0, 1, 0 };
            if (scen == 2) { idx_map[0] = 0; idx_map[1] = 0; }
            const secp384k1_pubkey *pk_ptrs[3];
            for (int k = 0; k < n_signers; k++) pk_ptrs[k] = &pks[idx_map[k]];

            secp384k1_xonly_pubkey agg_xpk;
            secp384k1_musig_keyagg_cache cache;
            if (!secp384k1_musig_pubkey_agg(ctx, &agg_xpk, &cache, pk_ptrs, (size_t)n_signers)) return 20;

            unsigned char tweak_plain[48] = {0}, tweak_xonly[48] = {0};
            if (scen == 1) {
                tweak_plain[0] = 0x2a; tweak_plain[47] = 0x19;
                tweak_xonly[0] = 0x5c; tweak_xonly[47] = 0x91;
                secp384k1_pubkey tweaked_pk;
                if (!secp384k1_musig_pubkey_ec_tweak_add(ctx, &tweaked_pk, &cache, tweak_plain)) return 21;
                if (!secp384k1_musig_pubkey_xonly_tweak_add(ctx, &tweaked_pk, &cache, tweak_xonly)) return 22;
                if (!secp384k1_xonly_pubkey_from_pubkey(ctx, &agg_xpk, NULL, &tweaked_pk)) return 23;
            }

            secp384k1_pubkey agg_full_pk;
            unsigned char agg_comp[49], agg_xbytes[48];
            size_t clen = 49;
            if (!secp384k1_musig_pubkey_get(ctx, &agg_full_pk, &cache)) return 24;
            if (!secp384k1_ec_pubkey_serialize(ctx, agg_comp, &clen, &agg_full_pk, SECP384K1_EC_COMPRESSED) || clen != 49) return 25;
            if (!secp384k1_xonly_pubkey_serialize(ctx, agg_xbytes, &agg_xpk)) return 26;

            unsigned char msg48[48], extra48[48];
            for (int b = 0; b < 48; b++) {
                msg48[b] = (unsigned char)((b * 7 + scen * 13 + 5) & 0xff);
                extra48[b] = (unsigned char)((b * 11 + scen * 3 + 1) & 0xff);
            }

            secp384k1_musig_secnonce secnonces[3];
            secp384k1_musig_pubnonce pubnonces[3];
            const secp384k1_musig_pubnonce *pubnonce_ptrs[3];
            unsigned char secrands_orig[3][48];
            unsigned char pubnonces_ser[3][98];
            for (int k = 0; k < n_signers; k++) {
                unsigned char sr[48];
                for (int b = 0; b < 48; b++) sr[b] = (unsigned char)((b * 3 + k * 29 + scen * 7 + 1) & 0xff);
                memcpy(secrands_orig[k], sr, 48);
                int ok;
                if (scen == 2) {
                    ok = secp384k1_musig_nonce_gen(ctx, &secnonces[k], &pubnonces[k], sr, NULL, &pks[idx_map[k]], NULL, NULL, NULL);
                } else {
                    ok = secp384k1_musig_nonce_gen(ctx, &secnonces[k], &pubnonces[k], sr, sks[idx_map[k]], &pks[idx_map[k]], msg48, &cache, extra48);
                }
                if (!ok) return 27;
                if (!secp384k1_musig_pubnonce_serialize(ctx, pubnonces_ser[k], &pubnonces[k])) return 28;
                pubnonce_ptrs[k] = &pubnonces[k];
            }

            secp384k1_musig_aggnonce aggnonce;
            unsigned char aggnonce_ser[98];
            if (!secp384k1_musig_nonce_agg(ctx, &aggnonce, pubnonce_ptrs, (size_t)n_signers)) return 29;
            if (!secp384k1_musig_aggnonce_serialize(ctx, aggnonce_ser, &aggnonce)) return 30;

            secp384k1_musig_session session;
            if (!secp384k1_musig_nonce_process(ctx, &session, &aggnonce, msg48, &cache)) return 31;

            secp384k1_musig_partial_sig psigs[3];
            const secp384k1_musig_partial_sig *psig_ptrs[3];
            unsigned char psigs_ser[3][48];
            for (int k = 0; k < n_signers; k++) {
                if (!secp384k1_musig_partial_sign(ctx, &psigs[k], &secnonces[k], &kps[idx_map[k]], &cache, &session)) return 32;
                if (!secp384k1_musig_partial_sig_verify(ctx, &psigs[k], &pubnonces[k], &pks[idx_map[k]], &cache, &session)) return 33;
                if (!secp384k1_musig_partial_sig_serialize(ctx, psigs_ser[k], &psigs[k])) return 34;
                psig_ptrs[k] = &psigs[k];
            }

            unsigned char final_sig[96];
            if (!secp384k1_musig_partial_sig_agg(ctx, final_sig, &session, psig_ptrs, (size_t)n_signers)) return 35;
            if (!secp384k1_schnorrsig_verify(ctx, final_sig, msg48, 48, &agg_xpk)) return 36;

            fprintf(s6, "MUSIG\t%d\t%d\t", scen, n_signers);
            print_hex(s6, agg_comp, 49); fputc('\t', s6);
            print_hex(s6, agg_xbytes, 48); fputc('\t', s6);
            print_hex(s6, tweak_plain, 48); fputc('\t', s6);
            print_hex(s6, tweak_xonly, 48); fputc('\t', s6);
            print_hex(s6, msg48, 48); fputc('\t', s6);
            print_hex(s6, extra48, 48); fputc('\t', s6);
            print_hex(s6, aggnonce_ser, 98); fputc('\t', s6);
            print_hex(s6, final_sig, 96);
            for (int k = 0; k < n_signers; k++) {
                fprintf(s6, "\t%d:", idx_map[k]);
                print_hex(s6, secrands_orig[k], 48); fputc(':', s6);
                print_hex(s6, pubnonces_ser[k], 98); fputc(':', s6);
                print_hex(s6, psigs_ser[k], 48);
            }
            fputc('\n', s6);
        }
        fclose(s6);
    }
    secp384k1_context_destroy(ctx);
    return 0;
}
EOF

  python3 - "$ROOT_DIR/Tests/SwiftSecp384k1Tests/Vectors/stage3-callebtc.json" "$WORK_DIR/callebtc.tsv" <<'PYEOF'
import json, sys
data = json.load(open(sys.argv[1]))
with open(sys.argv[2], "w") as f:
    for v in data["validSignatures"] + data["invalidSignatures"]:
        m = v["messageHex"] or "-"
        s = v["signature"] or "-"
        exp = 1 if v["expected"] else 0
        f.write(f"{v['label']}\t{v['publicKey']}\t{m}\t{s}\t{exp}\n")
PYEOF

  LIB_SECP="$(find "$WORK_DIR/callebtc-build" \( -name 'libsecp384k1.a' -o -name 'libsecp384k1*.dylib' -o -name 'libsecp384k1*.so*' \) | head -n 1)"
  cc -O2 -I"$WORK_DIR/callebtc/include" "$WORK_DIR/callebtc_xval.c" "$LIB_SECP" -Wl,-rpath,"$(dirname "$LIB_SECP")" -o "$WORK_DIR/callebtc_xval"
  "$WORK_DIR/callebtc_xval" "$WORK_DIR/callebtc.tsv" "$WORK_DIR/c-fresh.tsv" "$WORK_DIR/c-stage6.tsv"

  # Build SwiftSecp384k1 module and verify fresh Go + MIT C signatures in Swift
  find "$ROOT_DIR/Sources" -name '*.swift' -print0 | sort -z | xargs -0 \
    swiftc -O -whole-module-optimization -parse-as-library -module-name SwiftSecp384k1 \
    -emit-module -emit-module-path "$WORK_DIR/SwiftSecp384k1.swiftmodule" \
    -emit-object -o "$WORK_DIR/SwiftSecp384k1.o"

  cat > "$WORK_DIR/SwiftXVal.swift" <<'EOF'
import Foundation
import SwiftSecp384k1

func decodeHex(_ s: String) -> [UInt8] {
    if s == "-" || s.isEmpty { return [] }
    let chars = Array(s)
    var out: [UInt8] = []
    out.reserveCapacity(chars.count / 2)
    var i = 0
    while i < chars.count {
        out.append(UInt8(String(chars[i..<(i + 2)]), radix: 16)!)
        i += 2
    }
    return out
}

struct FreshEntry: Decodable {
    let label: String
    let secretKey: String
    let auxHex: String
    let publicKey: String
    let messageHex: String
    let signature: String
}

let goData = try Data(contentsOf: URL(fileURLWithPath: CommandLine.arguments[1]))
let goEntries = try JSONDecoder().decode([FreshEntry].self, from: goData)
for e in goEntries {
    let sk = decodeHex(e.secretKey), aux = decodeHex(e.auxHex)
    let pk = decodeHex(e.publicKey), msg = decodeHex(e.messageHex), sig = decodeHex(e.signature)
    precondition(Schnorr<RoasbeefSecp384k1>.verify(signature: sig, for: msg, publicKeyBytes: pk), "Failed Go \(e.label)")
    let swiftSk = try SecretKey<RoasbeefSecp384k1>(rawRepresentation: sk)
    precondition(swiftSk.publicKey.rawRepresentation == pk, "Pubkey mismatch Go \(e.label)")
    let swiftSig = try Schnorr<RoasbeefSecp384k1>.sign(msg, with: swiftSk, auxiliaryRandomness: aux)
    precondition(swiftSig.rawRepresentation == sig, "Deterministic CT sign mismatch Go \(e.label)")
    var bad = sig; bad[95] ^= 1
    precondition(!Schnorr<RoasbeefSecp384k1>.verify(signature: bad, for: msg, publicKeyBytes: pk), "Tampered Go \(e.label)")
}
print("SwiftSecp384k1 matched 100% bit-for-bit sign + verify on \(goEntries.count)/\(goEntries.count) Go Roasbeef@b6cb651 tuples.")

let cText = try String(contentsOfFile: CommandLine.arguments[2], encoding: .utf8)
var cCount = 0
for line in cText.split(separator: "\n") {
    let cols = line.split(separator: "\t").map(String.init)
    let label = cols[0], sk = decodeHex(cols[1]), aux = decodeHex(cols[2])
    let pk = decodeHex(cols[3]), msg = decodeHex(cols[4]), sig = decodeHex(cols[5])
    precondition(Schnorr<CallebtcSecp384k1>.verify(signature: sig, for: msg, publicKeyBytes: pk), "Failed C \(label)")
    let swiftSk = try SecretKey<CallebtcSecp384k1>(rawRepresentation: sk)
    precondition(swiftSk.publicKey.rawRepresentation == pk, "Pubkey mismatch C \(label)")
    let swiftSig = try Schnorr<CallebtcSecp384k1>.sign(msg, with: swiftSk, auxiliaryRandomness: aux)
    precondition(swiftSig.rawRepresentation == sig, "Deterministic CT sign mismatch C \(label)")
    var bad = sig; bad[95] ^= 1
    precondition(!Schnorr<CallebtcSecp384k1>.verify(signature: bad, for: msg, publicKeyBytes: pk), "Tampered C \(label)")
    cCount += 1
}
print("SwiftSecp384k1 matched 100% bit-for-bit sign + verify on \(cCount)/\(cCount) MIT C callebtc@5ec1579 tuples.")

let s6Text = try String(contentsOfFile: CommandLine.arguments[3], encoding: .utf8)
var s6Sks: [SecretKey<CallebtcSecp384k1>] = []
var s6Pks: [PublicKey<CallebtcSecp384k1>] = []
var pubCount = 0, ecdhCount = 0, musigCount = 0
for line in s6Text.split(separator: "\n") {
    let cols = line.split(separator: "\t").map(String.init)
    switch cols[0] {
    case "PUBKEY":
        let skBytes = decodeHex(cols[2])
        let comp = decodeHex(cols[3])
        let uncomp = decodeHex(cols[4])
        let sk = try SecretKey<CallebtcSecp384k1>(rawRepresentation: skBytes)
        precondition(sk.compressedPublicKey.rawRepresentation == comp, "Compressed pubkey mismatch")
        precondition(sk.compressedPublicKey.uncompressedRepresentation == uncomp, "Uncompressed pubkey mismatch")
        let parsedComp = try PublicKey<CallebtcSecp384k1>(rawRepresentation: comp)
        let parsedUncomp = try PublicKey<CallebtcSecp384k1>(uncompressedRepresentation: uncomp)
        precondition(parsedComp == parsedUncomp && parsedComp == sk.compressedPublicKey)
        s6Sks.append(sk)
        s6Pks.append(parsedComp)
        pubCount += 1
    case "ECDH":
        let sk = try SecretKey<CallebtcSecp384k1>(rawRepresentation: decodeHex(cols[2]))
        let peer = try PublicKey<CallebtcSecp384k1>(rawRepresentation: decodeHex(cols[3]))
        let expected = decodeHex(cols[4])
        let got = try ECDH<CallebtcSecp384k1>.sharedSecret(secretKey: sk, publicKey: peer)
        got.withUnsafeBytes { buf in
            precondition(Array(buf) == expected, "ECDH shared secret mismatch on \(cols[1])")
        }
        ecdhCount += 1
    case "MUSIG":
        let scen = Int(cols[1])!
        let nSigners = Int(cols[2])!
        let expAggComp = decodeHex(cols[3])
        let expAggX = decodeHex(cols[4])
        let tweakPlain = decodeHex(cols[5])
        let tweakXOnly = decodeHex(cols[6])
        let msg48 = decodeHex(cols[7])
        let extra48 = decodeHex(cols[8])
        let expAggNonce = decodeHex(cols[9])
        let expFinalSig = decodeHex(cols[10])

        var idxs: [Int] = []
        var secRands: [[UInt8]] = []
        var expPubNonces: [[UInt8]] = []
        var expPSigs: [[UInt8]] = []
        for k in 0..<nSigners {
            let parts = cols[11 + k].split(separator: ":").map(String.init)
            idxs.append(Int(parts[0])!)
            secRands.append(decodeHex(parts[1]))
            expPubNonces.append(decodeHex(parts[2]))
            expPSigs.append(decodeHex(parts[3]))
        }

        var keyAgg = try MuSig2<CallebtcSecp384k1>.KeyAggContext(publicKeys: idxs.map { s6Pks[$0] })
        if scen == 1 {
            keyAgg = try keyAgg.applyingPlainTweak(tweakPlain)
            keyAgg = try keyAgg.applyingXOnlyTweak(tweakXOnly)
        }
        precondition(keyAgg.aggregatedPublicKey.rawRepresentation == expAggComp, "MuSig2 agg comp mismatch scen=\(scen)")
        precondition(keyAgg.aggregatedXOnlyPublicKey.rawRepresentation == expAggX, "MuSig2 agg xonly mismatch scen=\(scen)")

        var secNonces: [MuSig2<CallebtcSecp384k1>.SecretNonce] = []
        var pubNonces: [MuSig2<CallebtcSecp384k1>.PublicNonce] = []
        for k in 0..<nSigners {
            var randCopy = secRands[k]
            let (sn, pn): (MuSig2<CallebtcSecp384k1>.SecretNonce, MuSig2<CallebtcSecp384k1>.PublicNonce)
            if scen == 2 {
                (sn, pn) = try MuSig2<CallebtcSecp384k1>.generateNonce(
                    sessionRandomness: &randCopy,
                    publicKey: s6Pks[idxs[k]]
                )
            } else {
                (sn, pn) = try MuSig2<CallebtcSecp384k1>.generateNonce(
                    sessionRandomness: &randCopy,
                    secretKey: s6Sks[idxs[k]],
                    publicKey: s6Pks[idxs[k]],
                    aggregatedPublicKey: keyAgg.aggregatedXOnlyPublicKey,
                    message: msg48,
                    extraInput: extra48
                )
            }
            precondition(randCopy.allSatisfy { $0 == 0 }, "sessionRandomness not wiped in place")
            precondition(pn.rawRepresentation == expPubNonces[k], "MuSig2 pubnonce mismatch scen=\(scen) k=\(k)")
            secNonces.append(sn)
            pubNonces.append(pn)
        }

        let aggNonce = try MuSig2<CallebtcSecp384k1>.aggregateNonces(pubNonces)
        precondition(aggNonce.rawRepresentation == expAggNonce, "MuSig2 aggnonce mismatch scen=\(scen)")

        let session = try MuSig2<CallebtcSecp384k1>.Session(
            aggregatedNonce: aggNonce,
            message: msg48,
            keyAggContext: keyAgg
        )

        var psigs: [MuSig2<CallebtcSecp384k1>.PartialSignature] = []
        for k in 0..<nSigners {
            var sn = secNonces[k]
            let psig = try MuSig2<CallebtcSecp384k1>.partialSign(
                secretNonce: &sn,
                secretKey: s6Sks[idxs[k]],
                keyAggContext: keyAgg,
                session: session
            )
            precondition(sn.isConsumed, "SecretNonce not consumed")
            precondition(psig.rawRepresentation == expPSigs[k], "MuSig2 partial sig mismatch scen=\(scen) k=\(k)")
            precondition(
                MuSig2<CallebtcSecp384k1>.verifyPartialSignature(
                    psig,
                    publicNonce: pubNonces[k],
                    publicKey: s6Pks[idxs[k]],
                    keyAggContext: keyAgg,
                    session: session
                ),
                "MuSig2 partial verify failed scen=\(scen) k=\(k)"
            )
            psigs.append(psig)
        }

        let finalSig = try MuSig2<CallebtcSecp384k1>.aggregatePartialSignatures(psigs, session: session)
        precondition(finalSig.rawRepresentation == expFinalSig, "MuSig2 final sig mismatch scen=\(scen)")
        precondition(
            Schnorr<CallebtcSecp384k1>.verify(finalSig, for: msg48, publicKey: keyAgg.aggregatedXOnlyPublicKey),
            "Schnorr verify failed on MuSig2 final sig scen=\(scen)"
        )
        musigCount += 1
    default:
        preconditionFailure("Unexpected stage6 line kind: \(cols[0])")
    }
}
precondition(pubCount == 3 && ecdhCount == 3 && musigCount == 3)
print("SwiftSecp384k1 matched 100% bit-for-bit Stage 6 PublicKey (\(pubCount)), ECDH (\(ecdhCount)), and MuSig2 (\(musigCount) full scenarios) against MIT C callebtc@5ec1579.")
EOF

  swiftc -O -I "$WORK_DIR" "$WORK_DIR/SwiftXVal.swift" "$WORK_DIR/SwiftSecp384k1.o" -o "$WORK_DIR/SwiftXVal"
  "$WORK_DIR/SwiftXVal" "$WORK_DIR/go-fresh.json" "$WORK_DIR/c-fresh.tsv" "$WORK_DIR/c-stage6.tsv"
  echo "Verified 3-way Schnorr + Stage 6 ECDH/MuSig2 black-box cross-validation across Go, MIT C, and SwiftSecp384k1."
}

case "$MODE" in
  --all)
    run_roasbeef
    run_callebtc
    run_schnorr_xval
    ;;
  --roasbeef)
    run_roasbeef
    ;;
  --callebtc)
    run_callebtc
    ;;
  --schnorr)
    run_schnorr_xval
    ;;
  *)
    echo "Usage: $0 [--all|--roasbeef|--callebtc|--schnorr]" >&2
    exit 2
    ;;
esac
