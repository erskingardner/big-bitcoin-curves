//! Constant-time check under Valgrind memcheck.
//!
//! This is the technique of `libsecp256k1`'s `ctime_tests` (Adam Langley's `ctgrind`): a
//! secret input is marked *undefined* with a memcheck client request, the operation runs, and
//! its output is marked defined again. Memcheck reports every conditional jump and every
//! memory access whose direction or address depends on undefined data, so a report between
//! those two points is a secret-dependent branch or table index in the compiled code.
//!
//! Unlike a timing measurement the verdict is deterministic and does not depend on machine
//! load. It is a statement about the machine code of one build (compiler version, target,
//! optimization level, arithmetic backend) on the inputs exercised below. It says nothing
//! about data-dependent *instruction* timing such as early-terminating multipliers
//! (`PSTATE.DIT`); `examples/ct_dudect.rs` measures that.
//!
//! Every check also runs on public inputs first and requires the secret-input result to be
//! identical, so a check cannot pass by not running. Two positive controls (a loop bounded by
//! a secret byte, and the variable-time `double_mul_vartime`) must be reported by memcheck,
//! otherwise the run fails: that proves the instrumentation is live in this very process.
//!
//! Run with `scripts/ctgrind.sh` (Linux on x86_64 or aarch64). Exit status: `0` all checks
//! clean and all controls reported, `1` a leak or a silent control, `3` not under Valgrind.

use core::hint::black_box;
use std::process::ExitCode;

use finneycurves::elliptic_curve::{
    ff::{Field, PrimeField},
    ops::Reduce,
    point::AffineCoordinates,
    subtle::{Choice, ConditionallySelectable, ConstantTimeEq, CtOption},
};

/// Valgrind client requests (`valgrind.h` / `memcheck.h`), reimplemented so that the check
/// needs neither the Valgrind headers nor a C compiler.
mod valgrind {
    /// `VG_USERREQ__RUNNING_ON_VALGRIND`.
    const RUNNING_ON_VALGRIND: usize = 0x1001;
    /// `VG_USERREQ__COUNT_ERRORS`.
    const COUNT_ERRORS: usize = 0x1201;
    /// `VG_USERREQ__MAKE_MEM_UNDEFINED` (memcheck tool base `'M','C'`, request 1).
    const MAKE_MEM_UNDEFINED: usize = 0x4d43_0001;
    /// `VG_USERREQ__MAKE_MEM_DEFINED` (memcheck tool base `'M','C'`, request 2).
    const MAKE_MEM_DEFINED: usize = 0x4d43_0002;

    /// `VALGRIND_DO_CLIENT_REQUEST_EXPR` for x86_64: `%rdx = client_request(%rax)`.
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    #[inline(always)]
    fn client_request(default: usize, args: &[usize; 6]) -> usize {
        let mut result = default;
        // SAFETY: outside Valgrind the sequence is a no-op (`rdi` is rotated by 128 bits in
        // total and `rbx` is exchanged with itself); under Valgrind it is replaced by the
        // request, which reads the six words behind `rax` and writes only `rdx`. The block is
        // not marked `nomem`, so the compiler assumes it may touch any exposed memory.
        unsafe {
            core::arch::asm!(
                "rol rdi, 3",
                "rol rdi, 13",
                "rol rdi, 61",
                "rol rdi, 51",
                "xchg rbx, rbx",
                in("rax") args.as_ptr(),
                inout("rdx") result,
                options(nostack),
            );
        }
        result
    }

    /// `VALGRIND_DO_CLIENT_REQUEST_EXPR` for AArch64: `x3 = client_request(x4)`.
    #[cfg(all(target_os = "linux", target_arch = "aarch64"))]
    #[inline(always)]
    fn client_request(default: usize, args: &[usize; 6]) -> usize {
        let mut result = default;
        // SAFETY: outside Valgrind the sequence is a no-op (`x12` is rotated by 128 bits in
        // total and `x10` is OR-ed with itself); under Valgrind it is replaced by the
        // request, which reads the six words behind `x4` and writes only `x3`. The block is
        // not marked `nomem`, so the compiler assumes it may touch any exposed memory.
        unsafe {
            core::arch::asm!(
                "ror x12, x12, #3",
                "ror x12, x12, #13",
                "ror x12, x12, #51",
                "ror x12, x12, #61",
                "orr x10, x10, x10",
                in("x4") args.as_ptr(),
                inout("x3") result,
                options(nostack),
            );
        }
        result
    }

    /// Platforms without a client-request sequence here: never "running on Valgrind".
    #[cfg(not(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    )))]
    #[inline(always)]
    fn client_request(default: usize, _args: &[usize; 6]) -> usize {
        default
    }

    /// `RUNNING_ON_VALGRIND`.
    pub fn is_running() -> bool {
        client_request(0, &[RUNNING_ON_VALGRIND, 0, 0, 0, 0, 0]) != 0
    }

    /// `VALGRIND_COUNT_ERRORS`: every error occurrence so far, duplicates included.
    pub fn error_count() -> usize {
        client_request(0, &[COUNT_ERRORS, 0, 0, 0, 0, 0])
    }

    /// `VALGRIND_MAKE_MEM_UNDEFINED` over `len` bytes at `ptr`.
    pub fn make_undefined(ptr: *mut u8, len: usize) {
        client_request(0, &[MAKE_MEM_UNDEFINED, ptr as usize, len, 0, 0, 0]);
    }

    /// `VALGRIND_MAKE_MEM_DEFINED` over `len` bytes at `ptr`.
    pub fn make_defined(ptr: *mut u8, len: usize) {
        client_request(0, &[MAKE_MEM_DEFINED, ptr as usize, len, 0, 0, 0]);
    }
}

/// A copy of `value` whose bytes memcheck treats as secret (undefined).
///
/// Only used on plain-data types (scalars, field elements, byte arrays): a tainted pointer
/// would make every access through it an error.
fn secret<T: Copy>(value: T) -> T {
    let mut slot = black_box(value);
    valgrind::make_undefined(core::ptr::from_mut(&mut slot).cast::<u8>(), size_of::<T>());
    slot
}

/// Declassify a whole value: the operation that produced it is over and it is public now.
fn public<T>(mut value: T) -> T {
    valgrind::make_defined(core::ptr::from_mut(&mut value).cast::<u8>(), size_of::<T>());
    value
}

/// Result bytes of one check: the outputs of the operation, appended without inspecting
/// them, so that they can be compared between the public-input and the secret-input run.
struct Out(Vec<u8>);

impl Out {
    fn new() -> Self {
        Self(Vec::with_capacity(4096))
    }

    fn bytes(mut self, bytes: impl AsRef<[u8]>) -> Self {
        self.0.extend_from_slice(bytes.as_ref());
        self
    }

    fn words(mut self, words: &[u64]) -> Self {
        for word in words {
            self.0.extend_from_slice(&word.to_le_bytes());
        }
        self
    }

    fn choice(mut self, choice: Choice) -> Self {
        self.0.push(choice.unwrap_u8());
        self
    }

    /// Declassify: the operation is over, its outputs are public from here on.
    fn reveal(mut self) -> Vec<u8> {
        valgrind::make_defined(self.0.as_mut_ptr(), self.0.len());
        self.0
    }
}

/// Deterministic input generator (SplitMix64).
struct Rng(u64);

impl Rng {
    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn fill(&mut self, out: &mut [u8]) {
        for chunk in out.chunks_mut(8) {
            let word = self.next_u64().to_le_bytes();
            chunk.copy_from_slice(&word[..chunk.len()]);
        }
    }
}

/// The positive controls run first, so that every memcheck report printed after the
/// separator line belongs to a constant-time check.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Phase {
    Controls,
    Checks,
}

/// Tally of the run.
#[derive(Default)]
struct Report {
    filter: Option<String>,
    checks: usize,
    leaks: usize,
    controls: usize,
    silent_controls: usize,
}

impl Report {
    fn selected(&self, label: &str) -> bool {
        self.filter.as_deref().is_none_or(|f| label.contains(f))
    }

    /// Run `body`, which must not make memcheck report anything.
    fn constant_time(&mut self, label: &str, body: impl FnOnce() -> Vec<u8>) -> Vec<u8> {
        let before = valgrind::error_count();
        let out = body();
        let errors = valgrind::error_count() - before;
        self.checks += 1;
        if errors == 0 {
            eprintln!("ok        {label}");
        } else {
            self.leaks += 1;
            eprintln!("LEAK      {label}  ({errors} memcheck errors)");
        }
        out
    }

    /// Run `body`, which is variable-time on purpose and must make memcheck report.
    fn control(&mut self, label: &str, body: impl FnOnce()) {
        let before = valgrind::error_count();
        body();
        let errors = valgrind::error_count() - before;
        self.controls += 1;
        if errors > 0 {
            eprintln!("reported  {label}  ({errors} memcheck errors, expected)");
        } else {
            self.silent_controls += 1;
            eprintln!("SILENT    {label}  (memcheck reported nothing)");
        }
    }
}

/// `check!(report, label, |a, b| expr)`: evaluate `expr` (an [`Out`]) on the public values of
/// `a`, `b`, then again on secret copies under memcheck, and require identical results.
macro_rules! check {
    ($report:expr, $label:expr, |$($v:ident),+| $body:expr) => {{
        let label: String = $label;
        if $report.selected(&label) {
            let want: Vec<u8> = {
                let out: Out = $body;
                out.0
            };
            let got = $report.constant_time(&label, || {
                $( let $v = secret($v); )+
                let out: Out = $body;
                out.reveal()
            });
            assert!(
                want == got,
                "{label}: the result on secret inputs differs from the result on public inputs"
            );
        }
    }};
}

macro_rules! curve_checks {
    ($report:expr, $phase:expr, $m:ident, $curve:literal, $len:literal) => {{
        use finneycurves::$m::{
            self as curve, AffinePoint, FieldBytes, FieldElement, NonZeroScalar, ProjectivePoint,
            Scalar,
        };

        let report: &mut Report = $report;
        let phase: Phase = $phase;
        let mut rng = Rng(0x5eed_0000_0000_0000 ^ $len);
        let mut raw = || {
            let mut bytes = [0u8; $len];
            rng.fill(&mut bytes);
            bytes
        };
        let name = |what: &str| format!("{} {}", $curve, what);

        let fe = |o: Out, x: FieldElement| o.bytes(x.to_repr());
        let fe_opt = |o: Out, x: CtOption<FieldElement>| {
            let is_some = x.is_some();
            o.bytes(x.unwrap_or(FieldElement::ZERO).to_repr())
                .choice(is_some)
        };
        let sc = |o: Out, x: Scalar| o.bytes(x.to_repr());
        let sc_opt = |o: Out, x: CtOption<Scalar>| {
            let is_some = x.is_some();
            o.bytes(x.unwrap_or(Scalar::ZERO).to_repr()).choice(is_some)
        };
        let affine = |o: Out, p: AffinePoint| o.bytes(p.x()).bytes(p.y()).choice(p.is_identity());
        let affine_opt = |o: Out, p: CtOption<AffinePoint>| {
            let is_some = p.is_some();
            affine(o, p.unwrap_or(AffinePoint::IDENTITY)).choice(is_some)
        };
        let projective = |o: Out, p: ProjectivePoint| affine(o, p.to_affine());

        // ---- inputs -------------------------------------------------------------------
        let a = FieldElement::reduce_bytes(&raw());
        let b = FieldElement::reduce_bytes(&raw());
        let zero = FieldElement::ZERO;
        let one = FieldElement::ONE;
        let minus_one = -FieldElement::ONE;
        let square = a.square();
        let non_square = square * FieldElement::MULTIPLICATIVE_GENERATOR;
        let mut below_p = raw();
        below_p[0] &= 0x7f;
        let mut below_n = raw();
        below_n[0] &= 0x7f;

        let k = <Scalar as Reduce<FieldBytes>>::reduce(&raw().into());
        let l = <Scalar as Reduce<FieldBytes>>::reduce(&raw().into());
        let mut small_bytes = [0u8; $len];
        small_bytes[$len - 1] = 0x2a;
        let small = <Scalar as Reduce<FieldBytes>>::reduce(&small_bytes.into());
        // Radix-16 digits that are all positive, respectively all negative after recoding.
        let positive_digits = <Scalar as Reduce<FieldBytes>>::reduce(&{
            let mut bytes = [0x11u8; $len];
            bytes[0] = 0x01;
            bytes.into()
        });
        let negative_digits = <Scalar as Reduce<FieldBytes>>::reduce(&{
            let mut bytes = [0x99u8; $len];
            bytes[0] = 0x09;
            bytes.into()
        });
        let scalars = [
            ("random", k),
            ("random 2", l),
            ("zero", Scalar::ZERO),
            ("one", Scalar::ONE),
            ("n - 1", -Scalar::ONE),
            ("small", small),
            ("positive digits", positive_digits),
            ("negative digits", negative_digits),
            ("lambda", curve::LAMBDA),
        ];
        let base = curve::mul_base_ct_affine(&l);
        let base_projective = ProjectivePoint::from(base);
        let nz = NonZeroScalar::new(k)
            .into_option()
            .expect("random scalar is non-zero");
        let nz_small = NonZeroScalar::new(small)
            .into_option()
            .expect("42 is non-zero");
        let aux = raw();
        let message: &[u8] = b"finneycurves constant-time check";
        let peer = curve::ellswift::EllSwiftPubKey::create_from_secret_with_aux(&nz_small, &aux);
        let ours = curve::ellswift::EllSwiftPubKey::create_from_secret_with_aux(&nz, &aux);
        // Drawn last, so that the inputs above do not depend on it.
        let mut ell_random = [0u8; 2 * $len];
        ell_random[..$len].copy_from_slice(&raw());
        ell_random[$len..].copy_from_slice(&raw());

        if phase == Phase::Controls {
            // The variable-time verifier path on a secret scalar must be reported.
            let label = name("control: double_mul_vartime on a secret scalar");
            if report.selected(&label) {
                report.control(&label, || {
                    let k = secret(k);
                    let mut out = curve::double_mul_vartime(&k, &base_projective, &k);
                    valgrind::make_defined(
                        core::ptr::from_mut(&mut out).cast::<u8>(),
                        size_of::<ProjectivePoint>(),
                    );
                    black_box(out);
                });
            }
        }

        if phase == Phase::Checks {
            // ---- base field ---------------------------------------------------------------
            check!(report, name("field add/sub/neg/double"), |a, b| {
                let o = Out::new();
                let o = fe(o, a + b);
                let o = fe(o, a - b);
                let o = fe(o, b - a);
                let o = fe(o, -a);
                fe(o, a.double())
            });
            check!(report, name("field mul/square"), |a, b| {
                let o = Out::new();
                let o = fe(o, a * b);
                let o = fe(o, a.square());
                fe(
                    o,
                    (a + b).square() - a.square() - b.square() - (a * b).double(),
                )
            });
            check!(report, name("field is_zero/is_odd/ct_eq/select"), |a, b| {
                let o = Out::new()
                    .choice(a.is_zero())
                    .choice((a - a).is_zero())
                    .choice((a + (-a)).is_zero())
                    .choice((a * b - b * a).is_zero())
                    .choice(a.is_odd())
                    .choice((-a).is_odd())
                    .choice(a.ct_eq(&b))
                    .choice(a.ct_eq(&a))
                    .choice((a - b).ct_eq(&-(b - a)));
                let o = fe(o, FieldElement::conditional_select(&a, &b, a.is_odd()));
                fe(o, FieldElement::conditional_select(&a, &b, b.is_odd()))
            });
            for (what, x) in [
                ("random", a),
                ("zero", zero),
                ("one", one),
                ("p - 1", minus_one),
            ] {
                check!(report, name(&format!("field invert ({what})")), |x| fe_opt(
                    Out::new(),
                    x.invert()
                ));
                check!(
                    report,
                    name(&format!("field encode/zero test ({what})")),
                    |x| {
                        let o = Out::new().choice(x.is_zero()).choice(x.is_odd());
                        fe(o, x)
                    }
                );
            }
            for (what, x) in [
                ("square", square),
                ("non-square", non_square),
                ("zero", zero),
            ] {
                check!(report, name(&format!("field sqrt ({what})")), |x| fe_opt(
                    Out::new(),
                    x.sqrt()
                ));
            }
            for (what, bytes) in [
                ("< p", below_p),
                (">= p", [0xffu8; $len]),
                ("zero", [0u8; $len]),
            ] {
                check!(report, name(&format!("field decode ({what})")), |bytes| {
                    let repr: FieldBytes = bytes.into();
                    let o = fe_opt(Out::new(), FieldElement::from_repr(repr));
                    fe(o, FieldElement::reduce_bytes(&bytes))
                });
            }

            // ---- scalar field -------------------------------------------------------------
            check!(report, name("scalar add/sub/neg/mul/square"), |k, l| {
                let o = Out::new();
                let o = sc(o, k + l);
                let o = sc(o, k - l);
                let o = sc(o, -k);
                let o = sc(o, k * l);
                let o = sc(o, k.square());
                o.choice(k.is_zero())
                    .choice((k - k).is_zero())
                    .choice(k.ct_eq(&l))
            });
            for (what, bytes) in [
                ("< n", below_n),
                (">= n", [0xffu8; $len]),
                ("zero", [0u8; $len]),
            ] {
                check!(
                    report,
                    name(&format!("scalar decode/reduce ({what})")),
                    |bytes| {
                        let repr: FieldBytes = bytes.into();
                        let o = sc_opt(Out::new(), Scalar::from_repr(repr));
                        sc(o, <Scalar as Reduce<FieldBytes>>::reduce(&repr))
                    }
                );
            }
            for (what, k) in scalars {
                check!(
                    report,
                    name(&format!("scalar invert ({what})")),
                    |k| sc_opt(Out::new(), Field::invert(&k))
                );
                check!(report, name(&format!("split_scalar_glv ({what})")), |k| {
                    let split = curve::split_scalar_glv(&k);
                    Out::new()
                        .words(&split.k1.to_words())
                        .choice(split.k1_neg)
                        .words(&split.k2.to_words())
                        .choice(split.k2_neg)
                });
            }

            // ---- group: secret scalar, public point ---------------------------------------
            for (what, k) in scalars {
                check!(report, name(&format!("mul_base_ct_affine ({what})")), |k| {
                    affine(Out::new(), curve::mul_base_ct_affine(&k))
                });
                check!(report, name(&format!("mul_base_ct ({what})")), |k| {
                    projective(Out::new(), curve::mul_base_ct(&k))
                });
                check!(report, name(&format!("mul_ct ({what})")), |k| projective(
                    Out::new(),
                    curve::mul_ct(&base_projective, &k)
                ));
                check!(report, name(&format!("mul_ct_affine ({what})")), |k| {
                    projective(Out::new(), curve::mul_ct_affine(&base, &k))
                });
            }
            check!(report, name("mul_ct (identity point)"), |k| projective(
                Out::new(),
                curve::mul_ct(&ProjectivePoint::IDENTITY, &k)
            ));
            check!(report, name("mul_ct_affine (identity point)"), |k| {
                projective(Out::new(), curve::mul_ct_affine(&AffinePoint::IDENTITY, &k))
            });
            check!(report, name("ProjectivePoint * Scalar (generic)"), |k| {
                projective(Out::new(), base_projective * k)
            });
            check!(
                report,
                name("ProjectivePoint::GENERATOR * Scalar (generic)"),
                |k| { projective(Out::new(), ProjectivePoint::GENERATOR * k) }
            );

            // ---- protocols whose secret path has no declassification point ----------------
            for (what, nz) in [("random", nz), ("small", nz_small)] {
                check!(
                    report,
                    name(&format!("ecdh::diffie_hellman_point ({what})")),
                    |nz| { affine_opt(Out::new(), curve::ecdh::diffie_hellman_point(&nz, &base)) }
                );
                check!(
                    report,
                    name(&format!("ecdh::diffie_hellman ({what})")),
                    |nz| {
                        let shared = curve::ecdh::diffie_hellman(&nz, &base);
                        let is_some = shared.is_some();
                        Out::new()
                            .bytes(shared.unwrap_or([0u8; $len]))
                            .choice(is_some)
                    }
                );
                check!(
                    report,
                    name(&format!("schnorr::SigningKey::from ({what})")),
                    |nz| {
                        let key = curve::schnorr::SigningKey::from(nz);
                        Out::new()
                            .bytes(key.verifying_key().to_bytes())
                            .bytes(key.to_bytes())
                    }
                );
                // Key generation plus signing, with the key and the auxiliary randomness both
                // secret. `sign_multipart_with_aux_ct` is the branch-free core behind every
                // signing method; its `CtOption` is declassified as a whole before unwrapping.
                check!(
                    report,
                    name(&format!("schnorr sign ({what})")),
                    |nz, aux| {
                        let key = curve::schnorr::SigningKey::from(nz);
                        let signed = public(key.sign_multipart_with_aux_ct(&[message], &aux));
                        let signature = signed.into_option().expect("the nonce is non-zero");
                        Out::new().bytes(signature.to_bytes())
                    }
                );
                check!(
                    report,
                    name(&format!("ellswift::ecdh_xonly_raw ({what})")),
                    |nz| { Out::new().bytes(curve::ellswift::ecdh_xonly_raw(&peer, &nz)) }
                );
                check!(
                    report,
                    name(&format!("ellswift::bip324_ecdh_xonly ({what})")),
                    |nz| {
                        Out::new()
                            .bytes(curve::ellswift::bip324_ecdh_xonly(&peer, &ours, &nz, true))
                            .bytes(curve::ellswift::bip324_ecdh_xonly(&peer, &ours, &nz, false))
                    }
                );
                // The signatures compared above are real ones.
                let key = curve::schnorr::SigningKey::from(nz);
                let signature = key
                    .sign_multipart_with_aux_ct(&[message], &aux)
                    .into_option()
                    .expect("the nonce is non-zero");
                key.verifying_key()
                    .verify(message, &signature)
                    .expect("the signature verifies");
            }
            // ElligatorSwift decoding of a secret encoding: `XSwiftEC` is specified to run in
            // constant time, including its substitutions for `u = 0`, `t = 0` and for
            // non-canonical field elements.
            for (what, encoding) in [
                ("random", ell_random),
                ("u = t = 0", [0u8; 2 * $len]),
                ("u, t >= p", [0xffu8; 2 * $len]),
            ] {
                check!(
                    report,
                    name(&format!("ellswift decode_xonly ({what})")),
                    |encoding| {
                        let key = curve::ellswift::EllSwiftPubKey::from_bytes(encoding);
                        Out::new().bytes(key.decode_xonly())
                    }
                );
            }
            for (what, bytes) in [
                ("< n", below_n),
                (">= n", [0xffu8; $len]),
                ("zero", [0u8; $len]),
            ] {
                check!(
                    report,
                    name(&format!("NonZeroScalar::from_repr ({what})")),
                    |bytes| {
                        let parsed = NonZeroScalar::from_repr(bytes.into());
                        let is_some = parsed.is_some();
                        Out::new()
                            .bytes(parsed.unwrap_or(nz_small).to_repr())
                            .choice(is_some)
                    }
                );
            }
        }
    }};
}

fn main() -> ExitCode {
    let mut report = Report::default();
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--filter" => report.filter = args.next(),
            other => {
                eprintln!("unknown argument `{other}` (supported: --filter <substring>)");
                return ExitCode::from(2);
            }
        }
    }

    let on_valgrind = valgrind::is_running();
    eprintln!(
        "finneycurves constant-time check (memcheck active: {})",
        if on_valgrind { "yes" } else { "NO" }
    );

    // Positive control for the instrumentation itself: a loop bounded by a secret byte.
    let label = "control: loop bounded by a secret byte";
    if report.selected(label) {
        report.control(label, || {
            let bound = secret(black_box(13u8));
            let mut acc = 0u32;
            for i in 0..u32::from(bound) {
                acc = black_box(acc.wrapping_add(i));
            }
            black_box(acc);
        });
    }

    curve_checks!(&mut report, Phase::Controls, secp384k1, "secp384k1", 48);
    curve_checks!(&mut report, Phase::Controls, secp512k1, "secp512k1", 64);
    curve_checks!(&mut report, Phase::Controls, finney384, "finney384", 48);
    curve_checks!(&mut report, Phase::Controls, finney512, "finney512", 64);
    eprintln!("--- memcheck reports above this line are expected (positive controls) ---");
    curve_checks!(&mut report, Phase::Checks, secp384k1, "secp384k1", 48);
    curve_checks!(&mut report, Phase::Checks, secp512k1, "secp512k1", 64);
    curve_checks!(&mut report, Phase::Checks, finney384, "finney384", 48);
    curve_checks!(&mut report, Phase::Checks, finney512, "finney512", 64);

    eprintln!(
        "summary: {} constant-time checks, {} leaking; {} positive controls, {} silent",
        report.checks, report.leaks, report.controls, report.silent_controls
    );
    if !on_valgrind {
        eprintln!("NOT RUNNING UNDER VALGRIND: nothing was checked (use scripts/ctgrind.sh)");
        return ExitCode::from(3);
    }
    if report.checks == 0 && report.controls == 0 {
        eprintln!("the filter selected nothing");
        return ExitCode::from(2);
    }
    if report.leaks > 0 || report.silent_controls > 0 {
        return ExitCode::from(1);
    }
    ExitCode::SUCCESS
}
