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

if [[ ! -f "${VEC384}" || ! -f "${VEC512}" ]]; then
    echo "ERROR: vector files missing; run 'cargo run --release --example gen_vectors' first." >&2
    exit 1
fi

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "${TMP_DIR}"' EXIT

cat > "${TMP_DIR}/main.go" <<'EOF'
package main

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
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

func main() {
	check384(os.Args[1])
	check512(os.Args[2])
}
EOF

echo "Running Go cross-check against github.com/roasbeef/finneycurves@${UPSTREAM_REV}..."
(
    cd "${TMP_DIR}"
    go mod init finneycurves_crosscheck >/dev/null 2>&1
    go get "github.com/roasbeef/finneycurves@${UPSTREAM_REV}" >/dev/null
    go run main.go "${VEC384}" "${VEC512}"
)
