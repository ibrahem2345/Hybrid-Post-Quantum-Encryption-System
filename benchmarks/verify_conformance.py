#!/usr/bin/env python3
"""Verification run: test suite, official test vectors and independent cross-checks.

Run from the repository root:

    python benchmarks/verify_conformance.py                       # print the report
    python benchmarks/verify_conformance.py --out benchmarks/VERIFICATION.md
    python benchmarks/verify_conformance.py --trials 100 --skip-pytest   # quicker

The report has four parts, each with the number of passed and failed checks:

1. The pytest suite, counted per test module (from a JUnit XML report).
2. NIST's ACVP test vectors for FIPS 203, per function and parameter set,
   evaluated here directly with Algorithms/ml_kem.py (independently of the
   pytest code).
3. The X-Wing test vectors for the hybrid KEM and the RFC 7748 vectors for X25519.
4. Random cross-checks against independent implementations:
   - OpenSSL's ML-KEM-768 and ML-KEM-1024 and X25519 (through `cryptography`):
     identical public keys from the same seed, decapsulation in both
     directions, identical implicit-rejection keys for modified ciphertexts;
   - kyber-py, a separate pure-Python implementation of FIPS 203, for all
     three parameter sets (optional: `pip install kyber-py`; OpenSSL offers no
     ML-KEM-512 binding in `cryptography`).

The exit status is 1 if any check fails. Nothing is written to the repository
unless --out is given.
"""
import argparse
import datetime
import gzip
import json
import os
import platform
import subprocess
import sys
import tempfile
import time
import xml.etree.ElementTree as ET
from collections import Counter, defaultdict
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.dont_write_bytecode = True
sys.path.insert(0, str(REPO_ROOT))

import cryptography  # noqa: E402
from cryptography.hazmat.backends import default_backend  # noqa: E402
from cryptography.hazmat.primitives import serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey  # noqa: E402

from Algorithms import hybrid_kem, ml_kem, x25519  # noqa: E402

try:
    from cryptography.hazmat.primitives.asymmetric import mlkem as openssl_mlkem
except ImportError:
    openssl_mlkem = None
try:
    from kyber_py import ml_kem as kyber_py
except ImportError:
    kyber_py = None

VECTORS = REPO_ROOT / "tests" / "vectors"
RAW = serialization.Encoding.Raw
RAW_PUB = serialization.PublicFormat.Raw


def cpu_model():
    try:
        for line in Path("/proc/cpuinfo").read_text().splitlines():
            if line.startswith("model name"):
                return line.split(":", 1)[1].strip()
    except OSError:
        pass
    return platform.processor() or "unknown CPU"


def environment():
    return {
        "date": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
        "commit": subprocess.run(["git", "rev-parse", "--short", "HEAD"], cwd=REPO_ROOT,
                                 capture_output=True, text=True).stdout.strip() or "unknown",
        "python": platform.python_version(),
        "platform": f"{platform.system()} {platform.release()} {platform.machine()}",
        "cpu": f"{cpu_model()}, {os.cpu_count()} logical CPUs",
        "cryptography": cryptography.__version__,
        "openssl": default_backend().openssl_version_text(),
        "kyber_py": _version("kyber-py") if kyber_py else "not installed",
    }


def _version(dist):
    from importlib.metadata import version
    try:
        return version(dist)
    except Exception:
        return "unknown"


# ------------------------------------------------------------------ 1. pytest

def run_pytest():
    with tempfile.TemporaryDirectory() as tmp:
        xml_path = Path(tmp) / "junit.xml"
        start = time.time()
        proc = subprocess.run([sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider",
                               f"--junitxml={xml_path}"], cwd=REPO_ROOT, capture_output=True, text=True)
        seconds = time.time() - start
        per_module = defaultdict(Counter)
        for case in ET.parse(xml_path).iter("testcase"):
            module = case.get("classname", "").split(".")[1] if "." in case.get("classname", "") else "?"
            if case.find("failure") is not None or case.find("error") is not None:
                per_module[module]["failed"] += 1
            elif case.find("skipped") is not None:
                per_module[module]["skipped"] += 1
            else:
                per_module[module]["passed"] += 1
    return per_module, seconds, proc.returncode


# ---------------------------------------------------------- 2. NIST ACVP vectors

def check_acvp():
    h = bytes.fromhex
    results = defaultdict(Counter)       # (function, parameter set) -> passed/failed
    for name in ("ML-KEM-keyGen-FIPS203", "ML-KEM-encapDecap-FIPS203"):
        with gzip.open(VECTORS / f"{name}.json.gz", "rt") as f:
            data = json.load(f)
        for group in data["testGroups"]:
            p = ml_kem.PARAMETER_SETS[group["parameterSet"]]
            function = group.get("function", "key generation")
            for t in group["tests"]:
                label = function
                if function == "key generation":
                    ok = ml_kem.keygen_internal(h(t["d"]), h(t["z"]), p) == (h(t["ek"]), h(t["dk"]))
                elif function == "encapsulation":
                    ok = ml_kem.encaps_internal(h(t["ek"]), h(t["m"]), p) == (h(t["k"]), h(t["c"]))
                elif function == "decapsulation":
                    label = "decapsulation, valid ciphertext" if t["testPassed"] else \
                        "decapsulation, modified ciphertext"
                    ok = ml_kem.decaps_internal(h(t["dk"]), h(t["c"]), p) == h(t["k"])
                elif function == "encapsulationKeyCheck":
                    label = "encapsulation key check"
                    ok = ml_kem.check_encapsulation_key(h(t["ek"]), p) is t["testPassed"]
                else:
                    label = "decapsulation key check"
                    ok = ml_kem.check_decapsulation_key(h(t["dk"]), p) is t["testPassed"]
                results[(label, p.name)]["passed" if ok else "failed"] += 1
    return results


# ------------------------------------------------ 3. X-Wing and RFC 7748 vectors

def check_xwing_and_rfc7748():
    results = Counter()
    vectors = json.loads((VECTORS / "xwing.json").read_text())["vectors"]
    for v in vectors:
        sk, pk = hybrid_kem.keygen(bytes.fromhex(v["seed"]))
        ss, ct = hybrid_kem.encaps(pk, bytes.fromhex(v["eseed"]))
        ok = (pk.hex() == v["pk"] and ct.hex() == v["ct"] and ss.hex() == v["ss"]
              and hybrid_kem.decaps(sk, ct).hex() == v["ss"])
        results["X-Wing vectors (public key, ciphertext, shared secret, decapsulation)",
                "passed" if ok else "failed"] += 1

    rfc = [
        ("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4",
         "e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c",
         "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552"),
        ("4b66e9d4d1b4673c5ad22691957d6af5c11b6421e0ea01d42ca4169e7918ba0d",
         "e5210f12786811d3f4b7959d0538ae2c31dbe7106fc03c3efc4cd549c715a413",
         "95cbde9476e8907d7aade45cb4b873f88b595a68799fa152e6f8f7647aac7957"),
    ]
    for k, u, out in rfc:
        ok = x25519.x25519(bytes.fromhex(k), bytes.fromhex(u)).hex() == out
        results["RFC 7748 X25519 vectors (section 5.2)", "passed" if ok else "failed"] += 1
    k = u = x25519.BASE_POINT
    for _ in range(1000):
        k, u = x25519.x25519(k, u), k
    ok = k.hex() == "684cf59ba83309552800ef566f2f4d3c1c3887c49360e3875f2eb94d99532c51"
    results["RFC 7748 X25519, 1000 iterations", "passed" if ok else "failed"] += 1
    return results


# --------------------------------------------------------- 4. cross-checks

def cross_checks(trials):
    results = defaultdict(Counter)

    def record(name, check, ok):
        results[(name, check)]["passed" if ok else "failed"] += 1

    if openssl_mlkem is not None:
        for name, cls in (("ML-KEM-768", openssl_mlkem.MLKEM768PrivateKey),
                          ("ML-KEM-1024", openssl_mlkem.MLKEM1024PrivateKey)):
            p = ml_kem.PARAMETER_SETS[name]
            for i in range(trials):
                d, z = os.urandom(32), os.urandom(32)
                ek, dk = ml_kem.keygen(p, d, z)
                lib = cls.from_seed_bytes(d + z)
                record(f"{name} vs OpenSSL", "same public key from the same seed",
                       lib.public_key().public_bytes(RAW, RAW_PUB) == ek)
                key, c = ml_kem.encaps(ek, p)
                record(f"{name} vs OpenSSL", "OpenSSL decapsulates our ciphertext", lib.decapsulate(c) == key)
                lib_key, lib_c = lib.public_key().encapsulate()
                record(f"{name} vs OpenSSL", "we decapsulate OpenSSL's ciphertext",
                       ml_kem.decaps(dk, lib_c, p) == lib_key)
                bad = bytearray(c)
                bad[i % len(bad)] ^= 1 << (i % 8)
                record(f"{name} vs OpenSSL", "same implicit-rejection key for a modified ciphertext",
                       ml_kem.decaps(dk, bytes(bad), p) == lib.decapsulate(bytes(bad)))

    if kyber_py is not None:
        for name, impl in (("ML-KEM-512", kyber_py.ML_KEM_512), ("ML-KEM-768", kyber_py.ML_KEM_768),
                           ("ML-KEM-1024", kyber_py.ML_KEM_1024)):
            p = ml_kem.PARAMETER_SETS[name]
            for _ in range(max(1, trials // 5)):
                d, z, m = os.urandom(32), os.urandom(32), os.urandom(32)
                ek, dk = ml_kem.keygen(p, d, z)
                record(f"{name} vs kyber-py", "same key pair from the same seed",
                       impl._keygen_internal(d, z) == (ek, dk))
                record(f"{name} vs kyber-py", "same key and ciphertext from the same message",
                       impl._encaps_internal(ek, m) == ml_kem.encaps_internal(ek, m, p))

    for _ in range(trials):
        ours = os.urandom(32)
        peer = X25519PrivateKey.generate()
        peer_pub = peer.public_key().public_bytes(RAW, RAW_PUB)
        lib_ours = X25519PrivateKey.from_private_bytes(ours)
        record("X25519 vs OpenSSL", "same public key and shared secret",
               x25519.public_key(ours) == lib_ours.public_key().public_bytes(RAW, RAW_PUB)
               and x25519.x25519(ours, peer_pub) == lib_ours.exchange(X25519PublicKey.from_public_bytes(peer_pub)))

    for _ in range(max(1, trials // 5)):
        sk, pk = hybrid_kem.keygen()
        ss, ct = hybrid_kem.encaps(pk)
        record("X25519 + ML-KEM-768", "random round trip", hybrid_kem.decaps(sk, ct) == ss)
    return results


# ------------------------------------------------------------------ report

def table(rows, first_header):
    lines = [f"| {first_header} | Passed | Failed |", "| --- | ---: | ---: |"]
    total = Counter()
    for label, counts in rows:
        lines.append(f"| {label} | {counts['passed']} | {counts['failed']} |")
        total.update(counts)
    lines.append(f"| **Total** | **{total['passed']}** | **{total['failed']}** |")
    return lines, total


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[1])
    parser.add_argument("--trials", type=int, default=500, help="random cross-checks per OpenSSL check")
    parser.add_argument("--skip-pytest", action="store_true", help="do not run the pytest suite")
    parser.add_argument("--out", type=Path, help="also write the Markdown report here")
    args = parser.parse_args()

    env = environment()
    failed = 0
    out = [
        "# Verification results",
        "",
        "Generated by `python benchmarks/verify_conformance.py"
        + (f" --trials {args.trials}" if args.trials != 500 else "") + "`.",
        "",
        "| Environment | |",
        "| --- | --- |",
        f"| Date | {env['date']} |",
        f"| Commit | `{env['commit']}` |",
        f"| Python | {env['python']} |",
        f"| Platform | {env['platform']} |",
        f"| CPU | {env['cpu']} |",
        f"| cryptography / OpenSSL | {env['cryptography']} / {env['openssl']} |",
        f"| kyber-py | {env['kyber_py']} |",
        "",
    ]

    if not args.skip_pytest:
        print("pytest ...", file=sys.stderr)
        per_module, seconds, _ = run_pytest()
        out += ["## 1. Test suite (pytest)", "",
                f"All test modules, {seconds:.0f} seconds. The same suite runs in CI on Python 3.11, 3.12 "
                "and 3.13.", "",
                "| Test module | Passed | Failed | Skipped |", "| --- | ---: | ---: | ---: |"]
        total = Counter()
        for module in sorted(per_module):
            c = per_module[module]
            total.update(c)
            out.append(f"| `{module}.py` | {c['passed']} | {c['failed']} | {c['skipped']} |")
        out += [f"| **Total** | **{total['passed']}** | **{total['failed']}** | **{total['skipped']}** |", ""]
        failed += total["failed"]

    print("NIST ACVP vectors ...", file=sys.stderr)
    acvp = check_acvp()
    order = ["key generation", "encapsulation", "decapsulation, valid ciphertext",
             "decapsulation, modified ciphertext", "encapsulation key check", "decapsulation key check"]
    rows = [(f"{label}, {p}", acvp[(label, p)]) for label in order
            for p in ("ML-KEM-512", "ML-KEM-768", "ML-KEM-1024") if (label, p) in acvp]
    lines, total = table(rows, "FIPS 203 function, parameter set")
    out += ["## 2. NIST ACVP test vectors for ML-KEM (FIPS 203)", "",
            "Every test case of NIST's vector set in `tests/vectors/`, evaluated directly with "
            "`Algorithms/ml_kem.py`. A modified ciphertext must yield the implicit-rejection key given "
            "by NIST; an invalid key must be refused by the input checks of section 7.", ""] + lines + [""]
    failed += total["failed"]

    print("X-Wing and RFC 7748 vectors ...", file=sys.stderr)
    xr = check_xwing_and_rfc7748()
    labels = sorted({k[0] for k in xr})
    lines, total = table([(label, Counter({s: xr[label, s] for s in ("passed", "failed")}))
                          for label in labels], "Vector set")
    out += ["## 3. X-Wing and X25519 test vectors", ""] + lines + [""]
    failed += total["failed"]

    print(f"cross-checks ({args.trials} trials) ...", file=sys.stderr)
    start = time.time()
    cc = cross_checks(args.trials)
    lines, total = table([(f"{name}: {check}", cc[(name, check)]) for name, check in cc],
                         "Implementation and check")
    out += ["## 4. Cross-checks against independent implementations", "",
            f"Random keys, messages and ciphertexts: {args.trials} trials per OpenSSL check, "
            f"{max(1, args.trials // 5)} per kyber-py check and per hybrid round trip "
            f"({time.time() - start:.0f} seconds). The libraries are used only as references here; "
            "the application uses this project's own ML-KEM, X25519 and hybrid KEM.", ""] + lines + [""]
    failed += total["failed"]

    out += ["## Summary", "",
            ("All checks passed." if failed == 0 else f"**{failed} checks failed.**")
            + " Speed and size measurements are in [RESULTS.md](RESULTS.md).", ""]
    text = "\n".join(out)
    print(text)
    if args.out:
        args.out.write_text(text, encoding="utf-8")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
