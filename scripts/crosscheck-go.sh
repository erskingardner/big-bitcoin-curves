#!/usr/bin/env bash
# Black-box cross-implementation equivalence check between finneycurves-rs
# JSON test vectors (`vectors/finney384_v1.json`, `vectors/finney512_v1.json`)
# and upstream `github.com/roasbeef/finneycurves` (Go: root `secp384k1` and
# `secp512k1` packages).
#
# Imports `github.com/roasbeef/finneycurves` strictly as an external Go module
# in an isolated temporary directory without modifying or vendoring upstream code.

set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
UPSTREAM_REV="${FINNEYCURVES_GO_REV:-41a059df945280752bc9578a394bfcdfa5e3d534}"

VEC384="${ROOT_DIR}/vectors/finney384_v1.json"
VEC512="${ROOT_DIR}/vectors/finney512_v1.json"
PROTO384="${ROOT_DIR}/vectors/finney384_protocols_v1.json"
PROTO512="${ROOT_DIR}/vectors/finney512_protocols_v1.json"

if [[ ! -f "${VEC384}" || ! -f "${VEC512}" || ! -f "${PROTO384}" || ! -f "${PROTO512}" ]]; then
    echo "ERROR: vector files missing; run 'cargo run --release --example gen_vectors' first." >&2
    exit 1
fi

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "${TMP_DIR}"' EXIT

cat > "${TMP_DIR}/main.go" <<'EOF'
package main

import (
	"bytes"
	"crypto/sha512"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
	"os"

	k384 "github.com/roasbeef/finneycurves"
	k512 "github.com/roasbeef/finneycurves/secp512k1"
)

type VectorFile struct {
	Schema     string `json:"schema"`
	Parameters struct {
		Curve          string `json:"curve"`
		SystematicName string `json:"systematic_name"`
		FieldBytes     int    `json:"field_bytes"`
		P              string `json:"p"`
		N              string `json:"n"`
		B              string `json:"b"`
		Gx             string `json:"gx"`
		Gy             string `json:"gy"`
		GCompressed    string `json:"g_compressed"`
		GXonly         string `json:"g_xonly"`
		Beta           string `json:"beta"`
		Lambda         string `json:"lambda"`
	} `json:"parameters"`
	FieldEncoding []struct {
		Label string `json:"label"`
		Bytes string `json:"bytes"`
		Valid bool   `json:"valid"`
	} `json:"field_encoding"`
	FieldOps []struct {
		Label          string  `json:"label"`
		A              string  `json:"a"`
		B              string  `json:"b"`
		Add            string  `json:"add"`
		Sub            string  `json:"sub"`
		Mul            string  `json:"mul"`
		ASquare        string  `json:"a_square"`
		ANeg           string  `json:"a_neg"`
		AInv           *string `json:"a_inv"`
		ASqrtPrincipal *string `json:"a_sqrt_principal"`
		ASqrtEven      *string `json:"a_sqrt_even"`
	} `json:"field_ops"`
	ScalarEncoding []struct {
		Label string `json:"label"`
		Bytes string `json:"bytes"`
		Valid bool   `json:"valid"`
	} `json:"scalar_encoding"`
	ScalarOps []struct {
		Label   string  `json:"label"`
		A       string  `json:"a"`
		B       string  `json:"b"`
		Add     string  `json:"add"`
		Sub     string  `json:"sub"`
		Mul     string  `json:"mul"`
		ASquare string  `json:"a_square"`
		ANeg    string  `json:"a_neg"`
		AInv    *string `json:"a_inv"`
		AIsHigh bool    `json:"a_is_high"`
	} `json:"scalar_ops"`
	PointValidation []struct {
		Label           string  `json:"label"`
		Compressed      string  `json:"compressed"`
		CompressedValid bool    `json:"compressed_valid"`
		CompressedX     *string `json:"compressed_x"`
		CompressedY     *string `json:"compressed_y"`
		Xonly           string  `json:"xonly"`
		XonlyValid      bool    `json:"xonly_valid"`
		XonlyX          *string `json:"xonly_x"`
		XonlyY          *string `json:"xonly_y"`
	} `json:"point_validation"`
	GroupLaw []struct {
		Label          string  `json:"label"`
		PScalar        string  `json:"p_scalar"`
		QScalar        string  `json:"q_scalar"`
		PInfinity      bool    `json:"p_infinity"`
		PX             *string `json:"p_x"`
		PY             *string `json:"p_y"`
		QInfinity      bool    `json:"q_infinity"`
		QX             *string `json:"q_x"`
		QY             *string `json:"q_y"`
		PDoubleInf     bool    `json:"p_double_infinity"`
		PDoubleX       *string `json:"p_double_x"`
		PDoubleY       *string `json:"p_double_y"`
		PPlusQInfinity bool    `json:"p_plus_q_infinity"`
		PPlusQX        *string `json:"p_plus_q_x"`
		PPlusQY        *string `json:"p_plus_q_y"`
	} `json:"group_law"`
	ScalarMul []struct {
		Label           string  `json:"label"`
		K               string  `json:"k"`
		KGInfinity      bool    `json:"k_g_infinity"`
		KGX             *string `json:"k_g_x"`
		KGY             *string `json:"k_g_y"`
		PScalar         string  `json:"p_scalar"`
		A               string  `json:"a"`
		B               string  `json:"b"`
		APInfinity      bool    `json:"a_p_infinity"`
		APX             *string `json:"a_p_x"`
		APY             *string `json:"a_p_y"`
		LincombInfinity bool    `json:"lincomb_infinity"`
		LincombX        *string `json:"lincomb_x"`
		LincombY        *string `json:"lincomb_y"`
	} `json:"scalar_mul"`
}

func mustHex48(s string) [48]byte {
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != 48 {
		panic(fmt.Sprintf("bad 48-byte hex %q: %v", s, err))
	}
	var out [48]byte
	copy(out[:], b)
	return out
}

func mustHex49(s string) [49]byte {
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != 49 {
		panic(fmt.Sprintf("bad 49-byte hex %q: %v", s, err))
	}
	var out [49]byte
	copy(out[:], b)
	return out
}

func mustHex64(s string) [64]byte {
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != 64 {
		panic(fmt.Sprintf("bad 64-byte hex %q: %v", s, err))
	}
	var out [64]byte
	copy(out[:], b)
	return out
}

func mustHex65(s string) [65]byte {
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != 65 {
		panic(fmt.Sprintf("bad 65-byte hex %q: %v", s, err))
	}
	var out [65]byte
	copy(out[:], b)
	return out
}

func assertEq(ctx, got, want string) {
	if got != want {
		panic(fmt.Sprintf("MISMATCH [%s]:\n  got:  %s\n  want: %s", ctx, got, want))
	}
}

func toAff384(j k384.JacobianPoint) k384.AffinePoint { return j.Affine() }
func toAff512(j k512.JacobianPoint) k512.AffinePoint { return j.Affine() }

func check384(path string) {
	raw, err := os.ReadFile(path)
	if err != nil {
		panic(err)
	}
	var vf VectorFile
	if err := json.Unmarshal(raw, &vf); err != nil {
		panic(err)
	}
	assertEq("384/schema", vf.Schema, "finneycurves-vectors-v1")

	gen := k384.Generator()
	gx := gen.X.Bytes()
	gy := gen.Y.Bytes()
	assertEq("384/G.x", hex.EncodeToString(gx[:]), vf.Parameters.Gx)
	assertEq("384/G.y", hex.EncodeToString(gy[:]), vf.Parameters.Gy)

	// Verify endomorphism pairing lambda * G == (beta * Gx, Gy)
	var beta k384.FieldVal
	bBeta := mustHex48(vf.Parameters.Beta)
	if _, ok := beta.SetBytes(&bBeta); !ok {
		panic("384/beta invalid")
	}
	var lam k384.Scalar
	bLam := mustHex48(vf.Parameters.Lambda)
	if _, ok := lam.SetBytes(&bLam); !ok {
		panic("384/lambda invalid")
	}
	lamG := toAff384(k384.ScalarBaseMult(&lam))
	var betaGx k384.FieldVal
	betaGx.Mul(&beta, &gen.X).Normalize()
	lamGX := lamG.X.Bytes()
	lamGY := lamG.Y.Bytes()
	betaGxB := betaGx.Bytes()
	assertEq("384/endo.x", hex.EncodeToString(lamGX[:]), hex.EncodeToString(betaGxB[:]))
	assertEq("384/endo.y", hex.EncodeToString(lamGY[:]), vf.Parameters.Gy)

	checks := 0

	for _, tc := range vf.FieldEncoding {
		b := mustHex48(tc.Bytes)
		var f k384.FieldVal
		_, ok := f.SetBytes(&b)
		if ok != tc.Valid {
			panic(fmt.Sprintf("384/field_encoding/%s: got valid=%v want %v", tc.Label, ok, tc.Valid))
		}
		if ok {
			out := f.Bytes()
			if !bytes.Equal(out[:], b[:]) {
				panic(fmt.Sprintf("384/field_encoding/%s roundtrip mismatch", tc.Label))
			}
		}
		checks++
	}

	for _, tc := range vf.FieldOps {
		ba, bb := mustHex48(tc.A), mustHex48(tc.B)
		var a, b, r k384.FieldVal
		if _, ok := a.SetBytes(&ba); !ok {
			panic(tc.Label)
		}
		if _, ok := b.SetBytes(&bb); !ok {
			panic(tc.Label)
		}
		out := r.Add(&a, &b).Normalize().Bytes()
		assertEq("384/fe_add/"+tc.Label, hex.EncodeToString(out[:]), tc.Add)
		out = r.Sub(&a, &b).Normalize().Bytes()
		assertEq("384/fe_sub/"+tc.Label, hex.EncodeToString(out[:]), tc.Sub)
		out = r.Mul(&a, &b).Normalize().Bytes()
		assertEq("384/fe_mul/"+tc.Label, hex.EncodeToString(out[:]), tc.Mul)
		out = r.Square(&a).Normalize().Bytes()
		assertEq("384/fe_sq/"+tc.Label, hex.EncodeToString(out[:]), tc.ASquare)
		out = r.Negate(&a).Normalize().Bytes()
		assertEq("384/fe_neg/"+tc.Label, hex.EncodeToString(out[:]), tc.ANeg)

		var invCt, invVt k384.FieldVal
		invCt.Inverse(&a).Normalize()
		invVt.InverseVar(&a).Normalize()
		if tc.AInv == nil {
			if !invCt.IsZero() || !invVt.IsZero() {
				panic("384/fe_inv zero expected 0")
			}
		} else {
			b1, b2 := invCt.Bytes(), invVt.Bytes()
			assertEq("384/fe_inv_ct/"+tc.Label, hex.EncodeToString(b1[:]), *tc.AInv)
			assertEq("384/fe_inv_vt/"+tc.Label, hex.EncodeToString(b2[:]), *tc.AInv)
		}

		var sq k384.FieldVal
		_, sqOk := sq.Sqrt(&a)
		if sqOk != (tc.ASqrtEven != nil) {
			panic(fmt.Sprintf("384/fe_sqrt/%s: got ok=%v want %v", tc.Label, sqOk, tc.ASqrtEven != nil))
		}
		if sqOk {
			sq.Normalize()
			pb := sq.Bytes()
			assertEq("384/fe_sqrt_principal/"+tc.Label, hex.EncodeToString(pb[:]), *tc.ASqrtPrincipal)
			if sq.IsOdd() {
				sq.Negate(&sq).Normalize()
			}
			eb := sq.Bytes()
			assertEq("384/fe_sqrt_even/"+tc.Label, hex.EncodeToString(eb[:]), *tc.ASqrtEven)
		}
		checks++
	}

	for _, tc := range vf.ScalarEncoding {
		b := mustHex48(tc.Bytes)
		var s k384.Scalar
		_, ok := s.SetBytes(&b)
		if ok != tc.Valid {
			panic(fmt.Sprintf("384/scalar_encoding/%s: got valid=%v want %v", tc.Label, ok, tc.Valid))
		}
		checks++
	}

	for _, tc := range vf.ScalarOps {
		ba, bb := mustHex48(tc.A), mustHex48(tc.B)
		var a, b, r k384.Scalar
		if _, ok := a.SetBytes(&ba); !ok {
			panic(tc.Label)
		}
		if _, ok := b.SetBytes(&bb); !ok {
			panic(tc.Label)
		}
		out := r.Add(&a, &b).Bytes()
		assertEq("384/sc_add/"+tc.Label, hex.EncodeToString(out[:]), tc.Add)
		out = r.Sub(&a, &b).Bytes()
		assertEq("384/sc_sub/"+tc.Label, hex.EncodeToString(out[:]), tc.Sub)
		out = r.Mul(&a, &b).Bytes()
		assertEq("384/sc_mul/"+tc.Label, hex.EncodeToString(out[:]), tc.Mul)
		out = r.Square(&a).Bytes()
		assertEq("384/sc_sq/"+tc.Label, hex.EncodeToString(out[:]), tc.ASquare)
		out = r.Negate(&a).Bytes()
		assertEq("384/sc_neg/"+tc.Label, hex.EncodeToString(out[:]), tc.ANeg)
		if a.IsHigh() != tc.AIsHigh {
			panic(fmt.Sprintf("384/sc_is_high/%s mismatch", tc.Label))
		}
		var invCt, invVt k384.Scalar
		invCt.Inverse(&a)
		invVt.InverseVar(&a)
		if tc.AInv == nil {
			if !invCt.IsZero() || !invVt.IsZero() {
				panic("384/sc_inv zero expected 0")
			}
		} else {
			b1, b2 := invCt.Bytes(), invVt.Bytes()
			assertEq("384/sc_inv_ct/"+tc.Label, hex.EncodeToString(b1[:]), *tc.AInv)
			assertEq("384/sc_inv_vt/"+tc.Label, hex.EncodeToString(b2[:]), *tc.AInv)
		}
		checks++
	}

	for _, tc := range vf.PointValidation {
		cb := mustHex49(tc.Compressed)
		tag := cb[0]
		var xBytes [48]byte
		copy(xBytes[:], cb[1:])
		var fx k384.FieldVal
		_, xOk := fx.SetBytes(&xBytes)
		var pt k384.AffinePoint
		compOk := (tag == 0x02 || tag == 0x03) && xOk && pt.LiftX(&fx, tag == 0x03)
		if compOk != tc.CompressedValid {
			panic(fmt.Sprintf("384/pt_comp/%s: got %v want %v", tc.Label, compOk, tc.CompressedValid))
		}
		if compOk {
			if !pt.IsOnCurve() {
				panic("384/pt_comp not on curve")
			}
			px, py := pt.X.Bytes(), pt.Y.Bytes()
			assertEq("384/pt_comp_x/"+tc.Label, hex.EncodeToString(px[:]), *tc.CompressedX)
			assertEq("384/pt_comp_y/"+tc.Label, hex.EncodeToString(py[:]), *tc.CompressedY)
		}

		xb := mustHex48(tc.Xonly)
		pk, err := k384.ParsePublicKey(&xb)
		xoOk := err == nil
		if xoOk != tc.XonlyValid {
			panic(fmt.Sprintf("384/pt_xonly/%s: got %v want %v", tc.Label, xoOk, tc.XonlyValid))
		}
		if xoOk {
			pkb := pk.Bytes()
			assertEq("384/pk_bytes/"+tc.Label, hex.EncodeToString(pkb[:]), tc.Xonly)
			var fxo k384.FieldVal
			fxo.SetBytes(&xb)
			var ptxo k384.AffinePoint
			if !ptxo.LiftX(&fxo, false) {
				panic("384/LiftX even failed after ParsePublicKey succeeded")
			}
			px, py := ptxo.X.Bytes(), ptxo.Y.Bytes()
			assertEq("384/pt_xonly_x/"+tc.Label, hex.EncodeToString(px[:]), *tc.XonlyX)
			assertEq("384/pt_xonly_y/"+tc.Label, hex.EncodeToString(py[:]), *tc.XonlyY)
		}
		checks++
	}

	checkPt384 := func(ctx string, got k384.AffinePoint, wantInf bool, wantX, wantY *string) {
		if got.Infinity != wantInf {
			panic(fmt.Sprintf("384/%s: got inf=%v want %v", ctx, got.Infinity, wantInf))
		}
		if !wantInf {
			if !got.IsOnCurve() {
				panic("384/" + ctx + " off curve")
			}
			gx, gy := got.X.Bytes(), got.Y.Bytes()
			assertEq("384/"+ctx+".x", hex.EncodeToString(gx[:]), *wantX)
			assertEq("384/"+ctx+".y", hex.EncodeToString(gy[:]), *wantY)
		}
	}

	for _, tc := range vf.GroupLaw {
		psb, qsb := mustHex48(tc.PScalar), mustHex48(tc.QScalar)
		var ps, qs k384.Scalar
		ps.SetBytes(&psb)
		qs.SetBytes(&qsb)
		jp := k384.ScalarBaseMult(&ps)
		jq := k384.ScalarBaseMult(&qs)
		ap, aq := jp.Affine(), jq.Affine()
		checkPt384("grp_p/"+tc.Label, ap, tc.PInfinity, tc.PX, tc.PY)
		checkPt384("grp_q/"+tc.Label, aq, tc.QInfinity, tc.QX, tc.QY)

		var jdbl, jsum, jsumMixed k384.JacobianPoint
		jdbl.Double(&jp)
		checkPt384("grp_dbl/"+tc.Label, jdbl.Affine(), tc.PDoubleInf, tc.PDoubleX, tc.PDoubleY)

		jsum.Add(&jp, &jq)
		checkPt384("grp_add/"+tc.Label, jsum.Affine(), tc.PPlusQInfinity, tc.PPlusQX, tc.PPlusQY)

		jsumMixed.AddAffine(&jp, &aq)
		checkPt384("grp_add_mixed/"+tc.Label, jsumMixed.Affine(), tc.PPlusQInfinity, tc.PPlusQX, tc.PPlusQY)
		checks++
	}

	for _, tc := range vf.ScalarMul {
		kb, psb, ab, bb := mustHex48(tc.K), mustHex48(tc.PScalar), mustHex48(tc.A), mustHex48(tc.B)
		var k, ps, a, b k384.Scalar
		k.SetBytes(&kb)
		ps.SetBytes(&psb)
		a.SetBytes(&ab)
		b.SetBytes(&bb)

		kg := toAff384(k384.ScalarBaseMult(&k))
		checkPt384("sm_kg/"+tc.Label, kg, tc.KGInfinity, tc.KGX, tc.KGY)

		kgVar := toAff384(k384.ScalarMult(&k, &gen))
		checkPt384("sm_kg_var/"+tc.Label, kgVar, tc.KGInfinity, tc.KGX, tc.KGY)

		pAff := toAff384(k384.ScalarBaseMult(&ps))
		ap := toAff384(k384.ScalarMult(&a, &pAff))
		checkPt384("sm_ap/"+tc.Label, ap, tc.APInfinity, tc.APX, tc.APY)

		lin := toAff384(k384.DoubleScalarMult(&a, &pAff, &b))
		checkPt384("sm_lin/"+tc.Label, lin, tc.LincombInfinity, tc.LincombX, tc.LincombY)
		checks++
	}

	fmt.Printf("OK [Finney-384 / secp384k1]: all %d vector records matched roasbeef/finneycurves bit-for-bit.\n", checks)
}

func check512(path string) {
	raw, err := os.ReadFile(path)
	if err != nil {
		panic(err)
	}
	var vf VectorFile
	if err := json.Unmarshal(raw, &vf); err != nil {
		panic(err)
	}
	assertEq("512/schema", vf.Schema, "finneycurves-vectors-v1")

	gen := k512.Generator()
	gx := gen.X.Bytes()
	gy := gen.Y.Bytes()
	assertEq("512/G.x", hex.EncodeToString(gx[:]), vf.Parameters.Gx)
	assertEq("512/G.y", hex.EncodeToString(gy[:]), vf.Parameters.Gy)

	var beta k512.FieldVal
	bBeta := mustHex64(vf.Parameters.Beta)
	if _, ok := beta.SetBytes(&bBeta); !ok {
		panic("512/beta invalid")
	}
	var lam k512.Scalar
	bLam := mustHex64(vf.Parameters.Lambda)
	if _, ok := lam.SetBytes(&bLam); !ok {
		panic("512/lambda invalid")
	}
	lamG := toAff512(k512.ScalarBaseMult(&lam))
	var betaGx k512.FieldVal
	betaGx.Mul(&beta, &gen.X).Normalize()
	lamGX := lamG.X.Bytes()
	lamGY := lamG.Y.Bytes()
	betaGxB := betaGx.Bytes()
	assertEq("512/endo.x", hex.EncodeToString(lamGX[:]), hex.EncodeToString(betaGxB[:]))
	assertEq("512/endo.y", hex.EncodeToString(lamGY[:]), vf.Parameters.Gy)

	checks := 0

	for _, tc := range vf.FieldEncoding {
		b := mustHex64(tc.Bytes)
		var f k512.FieldVal
		_, ok := f.SetBytes(&b)
		if ok != tc.Valid {
			panic(fmt.Sprintf("512/field_encoding/%s: got valid=%v want %v", tc.Label, ok, tc.Valid))
		}
		if ok {
			out := f.Bytes()
			if !bytes.Equal(out[:], b[:]) {
				panic(fmt.Sprintf("512/field_encoding/%s roundtrip mismatch", tc.Label))
			}
		}
		checks++
	}

	for _, tc := range vf.FieldOps {
		ba, bb := mustHex64(tc.A), mustHex64(tc.B)
		var a, b, r k512.FieldVal
		if _, ok := a.SetBytes(&ba); !ok {
			panic(tc.Label)
		}
		if _, ok := b.SetBytes(&bb); !ok {
			panic(tc.Label)
		}
		out := r.Add(&a, &b).Normalize().Bytes()
		assertEq("512/fe_add/"+tc.Label, hex.EncodeToString(out[:]), tc.Add)
		out = r.Sub(&a, &b).Normalize().Bytes()
		assertEq("512/fe_sub/"+tc.Label, hex.EncodeToString(out[:]), tc.Sub)
		out = r.Mul(&a, &b).Normalize().Bytes()
		assertEq("512/fe_mul/"+tc.Label, hex.EncodeToString(out[:]), tc.Mul)
		out = r.Square(&a).Normalize().Bytes()
		assertEq("512/fe_sq/"+tc.Label, hex.EncodeToString(out[:]), tc.ASquare)
		out = r.Negate(&a).Normalize().Bytes()
		assertEq("512/fe_neg/"+tc.Label, hex.EncodeToString(out[:]), tc.ANeg)

		var invCt, invVt k512.FieldVal
		invCt.Inverse(&a).Normalize()
		invVt.InverseVar(&a).Normalize()
		if tc.AInv == nil {
			if !invCt.IsZero() || !invVt.IsZero() {
				panic("512/fe_inv zero expected 0")
			}
		} else {
			b1, b2 := invCt.Bytes(), invVt.Bytes()
			assertEq("512/fe_inv_ct/"+tc.Label, hex.EncodeToString(b1[:]), *tc.AInv)
			assertEq("512/fe_inv_vt/"+tc.Label, hex.EncodeToString(b2[:]), *tc.AInv)
		}

		var sq k512.FieldVal
		_, sqOk := sq.Sqrt(&a)
		if sqOk != (tc.ASqrtEven != nil) {
			panic(fmt.Sprintf("512/fe_sqrt/%s: got ok=%v want %v", tc.Label, sqOk, tc.ASqrtEven != nil))
		}
		if sqOk {
			sq.Normalize()
			pb := sq.Bytes()
			assertEq("512/fe_sqrt_principal/"+tc.Label, hex.EncodeToString(pb[:]), *tc.ASqrtPrincipal)
			if sq.IsOdd() {
				sq.Negate(&sq).Normalize()
			}
			eb := sq.Bytes()
			assertEq("512/fe_sqrt_even/"+tc.Label, hex.EncodeToString(eb[:]), *tc.ASqrtEven)
		}
		checks++
	}

	for _, tc := range vf.ScalarEncoding {
		b := mustHex64(tc.Bytes)
		var s k512.Scalar
		_, ok := s.SetBytes(&b)
		if ok != tc.Valid {
			panic(fmt.Sprintf("512/scalar_encoding/%s: got valid=%v want %v", tc.Label, ok, tc.Valid))
		}
		checks++
	}

	for _, tc := range vf.ScalarOps {
		ba, bb := mustHex64(tc.A), mustHex64(tc.B)
		var a, b, r k512.Scalar
		if _, ok := a.SetBytes(&ba); !ok {
			panic(tc.Label)
		}
		if _, ok := b.SetBytes(&bb); !ok {
			panic(tc.Label)
		}
		out := r.Add(&a, &b).Bytes()
		assertEq("512/sc_add/"+tc.Label, hex.EncodeToString(out[:]), tc.Add)
		out = r.Sub(&a, &b).Bytes()
		assertEq("512/sc_sub/"+tc.Label, hex.EncodeToString(out[:]), tc.Sub)
		out = r.Mul(&a, &b).Bytes()
		assertEq("512/sc_mul/"+tc.Label, hex.EncodeToString(out[:]), tc.Mul)
		out = r.Square(&a).Bytes()
		assertEq("512/sc_sq/"+tc.Label, hex.EncodeToString(out[:]), tc.ASquare)
		out = r.Negate(&a).Bytes()
		assertEq("512/sc_neg/"+tc.Label, hex.EncodeToString(out[:]), tc.ANeg)
		if a.IsHigh() != tc.AIsHigh {
			panic(fmt.Sprintf("512/sc_is_high/%s mismatch", tc.Label))
		}
		var invCt, invVt k512.Scalar
		invCt.Inverse(&a)
		invVt.InverseVar(&a)
		if tc.AInv == nil {
			if !invCt.IsZero() || !invVt.IsZero() {
				panic("512/sc_inv zero expected 0")
			}
		} else {
			b1, b2 := invCt.Bytes(), invVt.Bytes()
			assertEq("512/sc_inv_ct/"+tc.Label, hex.EncodeToString(b1[:]), *tc.AInv)
			assertEq("512/sc_inv_vt/"+tc.Label, hex.EncodeToString(b2[:]), *tc.AInv)
		}
		checks++
	}

	for _, tc := range vf.PointValidation {
		cb := mustHex65(tc.Compressed)
		tag := cb[0]
		var xBytes [64]byte
		copy(xBytes[:], cb[1:])
		var fx k512.FieldVal
		_, xOk := fx.SetBytes(&xBytes)
		var pt k512.AffinePoint
		compOk := (tag == 0x02 || tag == 0x03) && xOk && pt.LiftX(&fx, tag == 0x03)
		if compOk != tc.CompressedValid {
			panic(fmt.Sprintf("512/pt_comp/%s: got %v want %v", tc.Label, compOk, tc.CompressedValid))
		}
		if compOk {
			if !pt.IsOnCurve() {
				panic("512/pt_comp not on curve")
			}
			px, py := pt.X.Bytes(), pt.Y.Bytes()
			assertEq("512/pt_comp_x/"+tc.Label, hex.EncodeToString(px[:]), *tc.CompressedX)
			assertEq("512/pt_comp_y/"+tc.Label, hex.EncodeToString(py[:]), *tc.CompressedY)
		}

		xb := mustHex64(tc.Xonly)
		pk, err := k512.ParsePublicKey(&xb)
		xoOk := err == nil
		if xoOk != tc.XonlyValid {
			panic(fmt.Sprintf("512/pt_xonly/%s: got %v want %v", tc.Label, xoOk, tc.XonlyValid))
		}
		if xoOk {
			pkb := pk.Bytes()
			assertEq("512/pk_bytes/"+tc.Label, hex.EncodeToString(pkb[:]), tc.Xonly)
			var fxo k512.FieldVal
			fxo.SetBytes(&xb)
			var ptxo k512.AffinePoint
			if !ptxo.LiftX(&fxo, false) {
				panic("512/LiftX even failed after ParsePublicKey succeeded")
			}
			px, py := ptxo.X.Bytes(), ptxo.Y.Bytes()
			assertEq("512/pt_xonly_x/"+tc.Label, hex.EncodeToString(px[:]), *tc.XonlyX)
			assertEq("512/pt_xonly_y/"+tc.Label, hex.EncodeToString(py[:]), *tc.XonlyY)
		}
		checks++
	}

	checkPt512 := func(ctx string, got k512.AffinePoint, wantInf bool, wantX, wantY *string) {
		if got.Infinity != wantInf {
			panic(fmt.Sprintf("512/%s: got inf=%v want %v", ctx, got.Infinity, wantInf))
		}
		if !wantInf {
			if !got.IsOnCurve() {
				panic("512/" + ctx + " off curve")
			}
			gx, gy := got.X.Bytes(), got.Y.Bytes()
			assertEq("512/"+ctx+".x", hex.EncodeToString(gx[:]), *wantX)
			assertEq("512/"+ctx+".y", hex.EncodeToString(gy[:]), *wantY)
		}
	}

	for _, tc := range vf.GroupLaw {
		psb, qsb := mustHex64(tc.PScalar), mustHex64(tc.QScalar)
		var ps, qs k512.Scalar
		ps.SetBytes(&psb)
		qs.SetBytes(&qsb)
		jp := k512.ScalarBaseMult(&ps)
		jq := k512.ScalarBaseMult(&qs)
		ap, aq := jp.Affine(), jq.Affine()
		checkPt512("grp_p/"+tc.Label, ap, tc.PInfinity, tc.PX, tc.PY)
		checkPt512("grp_q/"+tc.Label, aq, tc.QInfinity, tc.QX, tc.QY)

		var jdbl, jsum, jsumMixed k512.JacobianPoint
		jdbl.Double(&jp)
		checkPt512("grp_dbl/"+tc.Label, jdbl.Affine(), tc.PDoubleInf, tc.PDoubleX, tc.PDoubleY)

		jsum.Add(&jp, &jq)
		checkPt512("grp_add/"+tc.Label, jsum.Affine(), tc.PPlusQInfinity, tc.PPlusQX, tc.PPlusQY)

		jsumMixed.AddAffine(&jp, &aq)
		checkPt512("grp_add_mixed/"+tc.Label, jsumMixed.Affine(), tc.PPlusQInfinity, tc.PPlusQX, tc.PPlusQY)
		checks++
	}

	for _, tc := range vf.ScalarMul {
		kb, psb, ab, bb := mustHex64(tc.K), mustHex64(tc.PScalar), mustHex64(tc.A), mustHex64(tc.B)
		var k, ps, a, b k512.Scalar
		k.SetBytes(&kb)
		ps.SetBytes(&psb)
		a.SetBytes(&ab)
		b.SetBytes(&bb)

		kg := toAff512(k512.ScalarBaseMult(&k))
		checkPt512("sm_kg/"+tc.Label, kg, tc.KGInfinity, tc.KGX, tc.KGY)

		kgVar := toAff512(k512.ScalarMult(&k, &gen))
		checkPt512("sm_kg_var/"+tc.Label, kgVar, tc.KGInfinity, tc.KGX, tc.KGY)

		pAff := toAff512(k512.ScalarBaseMult(&ps))
		ap := toAff512(k512.ScalarMult(&a, &pAff))
		checkPt512("sm_ap/"+tc.Label, ap, tc.APInfinity, tc.APX, tc.APY)

		lin := toAff512(k512.DoubleScalarMult(&a, &pAff, &b))
		checkPt512("sm_lin/"+tc.Label, lin, tc.LincombInfinity, tc.LincombX, tc.LincombY)
		checks++
	}

	fmt.Printf("OK [Finney-512 / secp512k1]: all %d vector records matched roasbeef/finneycurves bit-for-bit.\n", checks)
}

type ProtocolVectorFile struct {
	Schema              string `json:"schema"`
	DomainTagsAndStatus struct {
		EllswiftMinus3Sqrt   string `json:"ellswift_minus_3_sqrt"`
		EllswiftXdhTagDraft  string `json:"ellswift_xdh_tag_draft"`
	} `json:"domain_tags_and_status"`
	SchnorrSignVerify []struct {
		Label   string  `json:"label"`
		Sk      string  `json:"sk"`
		XonlyPk string  `json:"xonly_pk"`
		Msg     string  `json:"msg"`
		Aux     *string `json:"aux"`
		Sig     string  `json:"sig"`
	} `json:"schnorr_sign_verify"`
	SchnorrVerifyOnly []struct {
		Label   string `json:"label"`
		XonlyPk string `json:"xonly_pk"`
		Msg     string `json:"msg"`
		Sig     string `json:"sig"`
		Valid   bool   `json:"valid"`
	} `json:"schnorr_verify_only"`
	XonlyTweak []struct {
		Label          string `json:"label"`
		BaseXonlyPk    string `json:"base_xonly_pk"`
		Tweak          string `json:"tweak"`
		TweakedXonlyPk string `json:"tweaked_xonly_pk"`
		YWasOdd        bool   `json:"y_was_odd"`
		Msg            string `json:"msg"`
		TweakedSig     string `json:"tweaked_sig"`
	} `json:"xonly_tweak"`
	Ecdh []struct {
		Label             string `json:"label"`
		AliceSk           string `json:"alice_sk"`
		BobPkCompressed   string `json:"bob_pk_compressed"`
		SharedX           string `json:"shared_x"`
		SharedY           string `json:"shared_y"`
		KdfShaCompressed  string `json:"kdf_sha_compressed"`
	} `json:"ecdh"`
	EllswiftDecode []struct {
		Label    string `json:"label"`
		Ellswift string `json:"ellswift"`
		XonlyPk  string `json:"xonly_pk"`
	} `json:"ellswift_decode"`
	EllswiftXdh []struct {
		Label                  string `json:"label"`
		AliceSk                string `json:"alice_sk"`
		AliceEllswift          string `json:"alice_ellswift"`
		AliceXonlyPk           string `json:"alice_xonly_pk"`
		BobSk                  string `json:"bob_sk"`
		BobEllswift            string `json:"bob_ellswift"`
		BobXonlyPk             string `json:"bob_xonly_pk"`
		SharedXRaw             string `json:"shared_x_raw"`
		Bip324XdhSharedSecret  string `json:"bip324_xdh_shared_secret"`
	} `json:"ellswift_xdh"`
	Musig2 []struct {
		Label      string `json:"label"`
		AggXonlyPk string `json:"agg_xonly_pk"`
		Msg        string `json:"msg"`
		AggSig     string `json:"agg_sig"`
	} `json:"musig2"`
}

func mustHexBytes(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(fmt.Sprintf("bad hex %q: %v", s, err))
	}
	return b
}

func mustHex96(s string) [96]byte {
	b := mustHexBytes(s)
	if len(b) != 96 {
		panic(fmt.Sprintf("expected 96B hex, got %d", len(b)))
	}
	var out [96]byte
	copy(out[:], b)
	return out
}

func mustHex128(s string) [128]byte {
	b := mustHexBytes(s)
	if len(b) != 128 {
		panic(fmt.Sprintf("expected 128B hex, got %d", len(b)))
	}
	var out [128]byte
	copy(out[:], b)
	return out
}

func xswiftecBig(raw, pBytes []byte, c0Hex string, width int) string {
	p, ok := new(big.Int).SetString(string(pBytes), 16)
	if !ok {
		panic("bad modulus hex")
	}
	c0, ok := new(big.Int).SetString(c0Hex, 16)
	if !ok {
		panic("bad c0 hex")
	}
	// Verify c0^2 == -3 mod p
	c0Sq := new(big.Int).Mul(c0, c0)
	c0Sq.Mod(c0Sq, p)
	if c0Sq.Cmp(new(big.Int).Sub(p, big.NewInt(3))) != 0 {
		panic("MINUS_3_SQRT^2 != -3 mod p")
	}

	u := new(big.Int).Mod(new(big.Int).SetBytes(raw[:width]), p)
	t := new(big.Int).Mod(new(big.Int).SetBytes(raw[width:]), p)
	if u.Sign() == 0 {
		u.SetInt64(1)
	}
	if t.Sign() == 0 {
		t.SetInt64(1)
	}
	b := big.NewInt(7)
	u3b := new(big.Int).Exp(u, big.NewInt(3), p)
	u3b.Add(u3b, b).Mod(u3b, p)
	t2 := new(big.Int).Mul(t, t)
	t2.Mod(t2, p)
	if new(big.Int).Mod(new(big.Int).Add(u3b, t2), p).Sign() == 0 {
		t.Lsh(t, 1).Mod(t, p)
		t2.Mul(t, t).Mod(t2, p)
	}
	twoTInv := new(big.Int).ModInverse(new(big.Int).Mod(new(big.Int).Lsh(t, 1), p), p)
	X := new(big.Int).Sub(u3b, t2)
	X.Mul(X, twoTInv).Mod(X, p)

	c0uInv := new(big.Int).ModInverse(new(big.Int).Mod(new(big.Int).Mul(c0, u), p), p)
	Y := new(big.Int).Add(X, t)
	Y.Mul(Y, c0uInv).Mod(Y, p)

	yInv := new(big.Int).ModInverse(Y, p)
	inv2 := new(big.Int).Rsh(new(big.Int).Add(p, big.NewInt(1)), 1)

	x1 := new(big.Int).Mul(Y, Y)
	x1.Lsh(x1, 2).Add(x1, u).Mod(x1, p)

	xy := new(big.Int).Mod(new(big.Int).Mul(X, yInv), p)
	negXY := new(big.Int).Mod(new(big.Int).Neg(xy), p)
	x2 := new(big.Int).Mod(new(big.Int).Mul(new(big.Int).Sub(negXY, u), inv2), p)
	x3 := new(big.Int).Mod(new(big.Int).Mul(new(big.Int).Sub(xy, u), inv2), p)

	exp := new(big.Int).Rsh(new(big.Int).Sub(p, big.NewInt(1)), 1)
	for _, cand := range []*big.Int{x1, x2, x3} {
		rhs := new(big.Int).Exp(cand, big.NewInt(3), p)
		rhs.Add(rhs, b).Mod(rhs, p)
		if rhs.Sign() == 0 || new(big.Int).Exp(rhs, exp, p).Cmp(big.NewInt(1)) == 0 {
			out := make([]byte, width)
			cb := cand.Bytes()
			copy(out[width-len(cb):], cb)
			return hex.EncodeToString(out)
		}
	}
	panic("XSwiftEC failed")
}

func checkProto384(path string) {
	raw, err := os.ReadFile(path)
	if err != nil {
		panic(err)
	}
	var pf ProtocolVectorFile
	if err := json.Unmarshal(raw, &pf); err != nil {
		panic(err)
	}
	assertEq("proto384/schema", pf.Schema, "finneycurves-protocols-v1")
	pHex := []byte("fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff29506ff")

	checks := 0

	for _, tc := range pf.SchnorrSignVerify {
		skb := mustHex48(tc.Sk)
		priv, err := k384.NewPrivateKey(&skb)
		if err != nil {
			panic(fmt.Sprintf("proto384/schnorr/%s NewPrivateKey: %v", tc.Label, err))
		}
		pkb := priv.PublicKey().Bytes()
		assertEq("proto384/schnorr_pk/"+tc.Label, hex.EncodeToString(pkb[:]), tc.XonlyPk)

		msg := mustHexBytes(tc.Msg)
		var sig [96]byte
		if tc.Aux == nil {
			sig = priv.Sign(msg, nil)
		} else {
			aux := mustHex48(*tc.Aux)
			sig = priv.Sign(msg, &aux)
		}
		assertEq("proto384/schnorr_sig/"+tc.Label, hex.EncodeToString(sig[:]), tc.Sig)
		if !priv.PublicKey().Verify(msg, &sig) {
			panic("proto384/schnorr_verify_self/" + tc.Label)
		}
		checks++
	}

	for _, tc := range pf.SchnorrVerifyOnly {
		pkb := mustHex48(tc.XonlyPk)
		msg := mustHexBytes(tc.Msg)
		sig := mustHex96(tc.Sig)
		pk, err := k384.ParsePublicKey(&pkb)
		got := err == nil && pk.Verify(msg, &sig)
		if got != tc.Valid {
			panic(fmt.Sprintf("proto384/schnorr_vo/%s: got %v want %v", tc.Label, got, tc.Valid))
		}
		checks++
	}

	for _, tc := range pf.XonlyTweak {
		basePkb := mustHex48(tc.BaseXonlyPk)
		tb := mustHex48(tc.Tweak)
		var fx k384.FieldVal
		fx.SetBytes(&basePkb)
		var basePt k384.AffinePoint
		if !basePt.LiftX(&fx, false) {
			panic("proto384/tweak LiftX failed")
		}
		var tSc k384.Scalar
		tSc.SetBytes(&tb)
		tG := k384.ScalarBaseMult(&tSc)
		var sumJac k384.JacobianPoint
		sumJac.AddAffine(&tG, &basePt)
		sumAff := sumJac.Affine()
		if sumAff.Y.IsOdd() != tc.YWasOdd {
			panic("proto384/tweak parity mismatch: " + tc.Label)
		}
		sx := sumAff.X.Bytes()
		assertEq("proto384/tweak_pk/"+tc.Label, hex.EncodeToString(sx[:]), tc.TweakedXonlyPk)

		twPk, err := k384.ParsePublicKey(&sx)
		if err != nil {
			panic(err)
		}
		sig := mustHex96(tc.TweakedSig)
		if !twPk.Verify(mustHexBytes(tc.Msg), &sig) {
			panic("proto384/tweak_sig verify failed: " + tc.Label)
		}
		checks++
	}

	for _, tc := range pf.Ecdh {
		ask := mustHex48(tc.AliceSk)
		bcomp := mustHex49(tc.BobPkCompressed)
		var sc k384.Scalar
		sc.SetBytes(&ask)
		var bx k384.FieldVal
		var bxb [48]byte
		copy(bxb[:], bcomp[1:])
		bx.SetBytes(&bxb)
		var bpt k384.AffinePoint
		if !bpt.LiftX(&bx, bcomp[0] == 0x03) {
			panic("proto384/ecdh LiftX failed")
		}
		shared := toAff384(k384.ScalarMult(&sc, &bpt))
		sx, sy := shared.X.Bytes(), shared.Y.Bytes()
		assertEq("proto384/ecdh_x/"+tc.Label, hex.EncodeToString(sx[:]), tc.SharedX)
		assertEq("proto384/ecdh_y/"+tc.Label, hex.EncodeToString(sy[:]), tc.SharedY)

		var comp [49]byte
		if shared.Y.IsOdd() {
			comp[0] = 0x03
		} else {
			comp[0] = 0x02
		}
		copy(comp[1:], sx[:])
		kdf := sha512.Sum384(comp[:])
		assertEq("proto384/ecdh_kdf/"+tc.Label, hex.EncodeToString(kdf[:]), tc.KdfShaCompressed)
		checks++
	}

	for _, tc := range pf.EllswiftDecode {
		raw := mustHexBytes(tc.Ellswift)
		gotX := xswiftecBig(raw, pHex, pf.DomainTagsAndStatus.EllswiftMinus3Sqrt, 48)
		assertEq("proto384/ellswift_decode/"+tc.Label, gotX, tc.XonlyPk)
		pkb := mustHex48(gotX)
		if _, err := k384.ParsePublicKey(&pkb); err != nil {
			panic("proto384/ellswift_decode produced off-curve x: " + tc.Label)
		}
		checks++
	}

	for _, tc := range pf.EllswiftXdh {
		aEll := mustHexBytes(tc.AliceEllswift)
		bEll := mustHexBytes(tc.BobEllswift)
		assertEq("proto384/ell_ax/"+tc.Label, xswiftecBig(aEll, pHex, pf.DomainTagsAndStatus.EllswiftMinus3Sqrt, 48), tc.AliceXonlyPk)
		assertEq("proto384/ell_bx/"+tc.Label, xswiftecBig(bEll, pHex, pf.DomainTagsAndStatus.EllswiftMinus3Sqrt, 48), tc.BobXonlyPk)

		ask := mustHex48(tc.AliceSk)
		var sc k384.Scalar
		sc.SetBytes(&ask)
		bxb := mustHex48(tc.BobXonlyPk)
		var fx k384.FieldVal
		fx.SetBytes(&bxb)
		var bpt k384.AffinePoint
		bpt.LiftX(&fx, false)
		shared := toAff384(k384.ScalarMult(&sc, &bpt))
		sx := shared.X.Bytes()
		assertEq("proto384/ell_rawx/"+tc.Label, hex.EncodeToString(sx[:]), tc.SharedXRaw)

		th := sha512.Sum384([]byte(pf.DomainTagsAndStatus.EllswiftXdhTagDraft))
		h := sha512.New384()
		h.Write(th[:])
		h.Write(th[:])
		h.Write(aEll)
		h.Write(bEll)
		h.Write(sx[:])
		assertEq("proto384/ell_xdh/"+tc.Label, hex.EncodeToString(h.Sum(nil)), tc.Bip324XdhSharedSecret)
		checks++
	}

	for _, tc := range pf.Musig2 {
		pkb := mustHex48(tc.AggXonlyPk)
		pk, err := k384.ParsePublicKey(&pkb)
		if err != nil {
			panic("proto384/musig2 ParsePublicKey failed: " + tc.Label)
		}
		sig := mustHex96(tc.AggSig)
		if !pk.Verify(mustHexBytes(tc.Msg), &sig) {
			panic("proto384/musig2 Go PublicKey.Verify rejected aggregate sig: " + tc.Label)
		}
		checks++
	}

	fmt.Printf("OK [Finney-384 Protocols]: all %d protocol records (Schnorr, Tweaking, ECDH, ElligatorSwift, MuSig2) verified in Go.\n", checks)
}

func checkProto512(path string) {
	raw, err := os.ReadFile(path)
	if err != nil {
		panic(err)
	}
	var pf ProtocolVectorFile
	if err := json.Unmarshal(raw, &pf); err != nil {
		panic(err)
	}
	assertEq("proto512/schema", pf.Schema, "finneycurves-protocols-v1")
	pHex := []byte("ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffed44cbc3")

	checks := 0

	for _, tc := range pf.SchnorrSignVerify {
		skb := mustHex64(tc.Sk)
		priv, err := k512.NewPrivateKey(&skb)
		if err != nil {
			panic(fmt.Sprintf("proto512/schnorr/%s NewPrivateKey: %v", tc.Label, err))
		}
		pkb := priv.PublicKey().Bytes()
		assertEq("proto512/schnorr_pk/"+tc.Label, hex.EncodeToString(pkb[:]), tc.XonlyPk)

		msg := mustHexBytes(tc.Msg)
		var sig [128]byte
		if tc.Aux == nil {
			sig = priv.Sign(msg, nil)
		} else {
			aux := mustHex64(*tc.Aux)
			sig = priv.Sign(msg, &aux)
		}
		assertEq("proto512/schnorr_sig/"+tc.Label, hex.EncodeToString(sig[:]), tc.Sig)
		if !priv.PublicKey().Verify(msg, &sig) {
			panic("proto512/schnorr_verify_self/" + tc.Label)
		}
		checks++
	}

	for _, tc := range pf.SchnorrVerifyOnly {
		pkb := mustHex64(tc.XonlyPk)
		msg := mustHexBytes(tc.Msg)
		sig := mustHex128(tc.Sig)
		pk, err := k512.ParsePublicKey(&pkb)
		got := err == nil && pk.Verify(msg, &sig)
		if got != tc.Valid {
			panic(fmt.Sprintf("proto512/schnorr_vo/%s: got %v want %v", tc.Label, got, tc.Valid))
		}
		checks++
	}

	for _, tc := range pf.XonlyTweak {
		basePkb := mustHex64(tc.BaseXonlyPk)
		tb := mustHex64(tc.Tweak)
		var fx k512.FieldVal
		fx.SetBytes(&basePkb)
		var basePt k512.AffinePoint
		if !basePt.LiftX(&fx, false) {
			panic("proto512/tweak LiftX failed")
		}
		var tSc k512.Scalar
		tSc.SetBytes(&tb)
		tG := k512.ScalarBaseMult(&tSc)
		var sumJac k512.JacobianPoint
		sumJac.AddAffine(&tG, &basePt)
		sumAff := sumJac.Affine()
		if sumAff.Y.IsOdd() != tc.YWasOdd {
			panic("proto512/tweak parity mismatch: " + tc.Label)
		}
		sx := sumAff.X.Bytes()
		assertEq("proto512/tweak_pk/"+tc.Label, hex.EncodeToString(sx[:]), tc.TweakedXonlyPk)

		twPk, err := k512.ParsePublicKey(&sx)
		if err != nil {
			panic(err)
		}
		sig := mustHex128(tc.TweakedSig)
		if !twPk.Verify(mustHexBytes(tc.Msg), &sig) {
			panic("proto512/tweak_sig verify failed: " + tc.Label)
		}
		checks++
	}

	for _, tc := range pf.Ecdh {
		ask := mustHex64(tc.AliceSk)
		bcomp := mustHex65(tc.BobPkCompressed)
		var sc k512.Scalar
		sc.SetBytes(&ask)
		var bx k512.FieldVal
		var bxb [64]byte
		copy(bxb[:], bcomp[1:])
		bx.SetBytes(&bxb)
		var bpt k512.AffinePoint
		if !bpt.LiftX(&bx, bcomp[0] == 0x03) {
			panic("proto512/ecdh LiftX failed")
		}
		shared := toAff512(k512.ScalarMult(&sc, &bpt))
		sx, sy := shared.X.Bytes(), shared.Y.Bytes()
		assertEq("proto512/ecdh_x/"+tc.Label, hex.EncodeToString(sx[:]), tc.SharedX)
		assertEq("proto512/ecdh_y/"+tc.Label, hex.EncodeToString(sy[:]), tc.SharedY)

		var comp [65]byte
		if shared.Y.IsOdd() {
			comp[0] = 0x03
		} else {
			comp[0] = 0x02
		}
		copy(comp[1:], sx[:])
		kdf := sha512.Sum512(comp[:])
		assertEq("proto512/ecdh_kdf/"+tc.Label, hex.EncodeToString(kdf[:]), tc.KdfShaCompressed)
		checks++
	}

	for _, tc := range pf.EllswiftDecode {
		raw := mustHexBytes(tc.Ellswift)
		gotX := xswiftecBig(raw, pHex, pf.DomainTagsAndStatus.EllswiftMinus3Sqrt, 64)
		assertEq("proto512/ellswift_decode/"+tc.Label, gotX, tc.XonlyPk)
		pkb := mustHex64(gotX)
		if _, err := k512.ParsePublicKey(&pkb); err != nil {
			panic("proto512/ellswift_decode produced off-curve x: " + tc.Label)
		}
		checks++
	}

	for _, tc := range pf.EllswiftXdh {
		aEll := mustHexBytes(tc.AliceEllswift)
		bEll := mustHexBytes(tc.BobEllswift)
		assertEq("proto512/ell_ax/"+tc.Label, xswiftecBig(aEll, pHex, pf.DomainTagsAndStatus.EllswiftMinus3Sqrt, 64), tc.AliceXonlyPk)
		assertEq("proto512/ell_bx/"+tc.Label, xswiftecBig(bEll, pHex, pf.DomainTagsAndStatus.EllswiftMinus3Sqrt, 64), tc.BobXonlyPk)

		ask := mustHex64(tc.AliceSk)
		var sc k512.Scalar
		sc.SetBytes(&ask)
		bxb := mustHex64(tc.BobXonlyPk)
		var fx k512.FieldVal
		fx.SetBytes(&bxb)
		var bpt k512.AffinePoint
		bpt.LiftX(&fx, false)
		shared := toAff512(k512.ScalarMult(&sc, &bpt))
		sx := shared.X.Bytes()
		assertEq("proto512/ell_rawx/"+tc.Label, hex.EncodeToString(sx[:]), tc.SharedXRaw)

		th := sha512.Sum512([]byte(pf.DomainTagsAndStatus.EllswiftXdhTagDraft))
		h := sha512.New()
		h.Write(th[:])
		h.Write(th[:])
		h.Write(aEll)
		h.Write(bEll)
		h.Write(sx[:])
		assertEq("proto512/ell_xdh/"+tc.Label, hex.EncodeToString(h.Sum(nil)), tc.Bip324XdhSharedSecret)
		checks++
	}

	for _, tc := range pf.Musig2 {
		pkb := mustHex64(tc.AggXonlyPk)
		pk, err := k512.ParsePublicKey(&pkb)
		if err != nil {
			panic("proto512/musig2 ParsePublicKey failed: " + tc.Label)
		}
		sig := mustHex128(tc.AggSig)
		if !pk.Verify(mustHexBytes(tc.Msg), &sig) {
			panic("proto512/musig2 Go PublicKey.Verify rejected aggregate sig: " + tc.Label)
		}
		checks++
	}

	fmt.Printf("OK [Finney-512 Protocols]: all %d protocol records (Schnorr, Tweaking, ECDH, ElligatorSwift, MuSig2) verified in Go.\n", checks)
}

func main() {
	check384(os.Args[1])
	check512(os.Args[2])
	checkProto384(os.Args[3])
	checkProto512(os.Args[4])
}
EOF

echo "Running Go cross-check against github.com/roasbeef/finneycurves@${UPSTREAM_REV}..."
(
    cd "${TMP_DIR}"
    go mod init finneycurves_crosscheck >/dev/null 2>&1
    go get "github.com/roasbeef/finneycurves@${UPSTREAM_REV}" >/dev/null
    go run main.go "${VEC384}" "${VEC512}" "${PROTO384}" "${PROTO512}"
)
