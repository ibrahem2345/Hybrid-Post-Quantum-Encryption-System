#!/usr/bin/env python3
"""Benchmark: RSA against ML-KEM and the hybrid KEM, in time and in bytes.

Run from the repository root:

    python benchmarks/bench_kem.py                         # print the report
    python benchmarks/bench_kem.py --out benchmarks/RESULTS.md --charts docs/images
    python benchmarks/bench_kem.py --quick                 # few runs, for a smoke test

What is measured:

1. Key establishment, i.e. getting a 32-byte secret from sender to receiver:
   key generation, encapsulation (or RSA-OAEP key wrap) and decapsulation (or
   unwrap), for RSA-2048 and RSA-3072, X25519, ML-KEM-512/768/1024 and the
   hybrid X25519 + ML-KEM-768 (X-Wing). Every scheme is measured in OpenSSL's
   compiled implementation (through the `cryptography` library) where one
   exists, and the from-scratch schemes of this project are measured as well.
   The OpenSSL rows compare the algorithms; the rows of this project show what
   the readable pure-Python code costs.
2. Sizes of public keys, ciphertexts and private keys, which do not depend on
   the implementation.
3. The three file pipelines of the application on a 1 MiB file, and the
   throughput of the project's from-scratch AES next to the library's AES-GCM.

Charts (PNG) need matplotlib (requirements-dev.txt); everything else needs only
requirements.txt. Key files are created in a temporary directory.
"""
import argparse
import datetime
import json
import os
import platform
import statistics
import sys
import tempfile
import time
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.dont_write_bytecode = True
sys.path.insert(0, str(REPO_ROOT))

import cryptography  # noqa: E402
from cryptography.hazmat.primitives import hashes, serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import padding, rsa  # noqa: E402
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey  # noqa: E402
from cryptography.hazmat.primitives.ciphers.aead import AESGCM  # noqa: E402

from Algorithms import AES, hybrid_kem, ml_kem, x25519  # noqa: E402

try:
    from cryptography.hazmat.primitives.asymmetric import mlkem as openssl_mlkem
except ImportError:          # cryptography < 47
    openssl_mlkem = None

RAW = serialization.Encoding.Raw
DER = serialization.Encoding.DER


def timed(fn, runs, min_time=0.02):
    """Median seconds per call over `runs` samples; fast calls are batched."""
    fn()
    start = time.perf_counter()
    fn()
    once = time.perf_counter() - start
    batch = max(1, int(min_time / once)) if once < min_time else 1
    samples = []
    for _ in range(runs):
        start = time.perf_counter()
        for _ in range(batch):
            fn()
        samples.append((time.perf_counter() - start) / batch)
    return statistics.median(samples)


# ------------------------------------------------------------------ schemes

def scheme_rsa(bits):
    def setup():
        return rsa.generate_private_key(public_exponent=65537, key_size=bits)
    oaep = padding.OAEP(padding.MGF1(hashes.SHA256()), hashes.SHA256(), None)
    key = setup()
    pub = key.public_key()
    secret = os.urandom(32)
    wrapped = pub.encrypt(secret, oaep)
    assert key.decrypt(wrapped, oaep) == secret
    return {
        "keygen": setup,
        "encaps": lambda: pub.encrypt(secret, oaep),
        "decaps": lambda: key.decrypt(wrapped, oaep),
        "public": len(pub.public_bytes(DER, serialization.PublicFormat.SubjectPublicKeyInfo)),
        "ciphertext": len(wrapped),
        "private": len(key.private_bytes(DER, serialization.PrivateFormat.PKCS8,
                                         serialization.NoEncryption())),
    }


def scheme_x25519_openssl():
    key = X25519PrivateKey.generate()
    pub = key.public_key()

    def encaps():
        eph = X25519PrivateKey.generate()
        return eph.exchange(pub), eph.public_key()
    _, eph_pub = encaps()
    return {"keygen": X25519PrivateKey.generate, "encaps": encaps,
            "decaps": lambda: key.exchange(eph_pub), "public": 32, "ciphertext": 32, "private": 32}


def scheme_x25519_ours():
    sk = x25519.generate_private_key()
    pk = x25519.public_key(sk)

    def encaps():
        eph = x25519.generate_private_key()
        return x25519.shared_secret(eph, pk), x25519.public_key(eph)
    ss, ct = encaps()
    assert x25519.shared_secret(sk, ct) == ss
    return {"keygen": lambda: x25519.public_key(x25519.generate_private_key()), "encaps": encaps,
            "decaps": lambda: x25519.shared_secret(sk, ct), "public": 32, "ciphertext": 32, "private": 32}


def scheme_mlkem_openssl(name):
    cls = {"ML-KEM-768": openssl_mlkem.MLKEM768PrivateKey,
           "ML-KEM-1024": openssl_mlkem.MLKEM1024PrivateKey}[name]
    key = cls.generate()
    pub = key.public_key()
    ss, ct = pub.encapsulate()
    assert key.decapsulate(ct) == ss
    p = ml_kem.PARAMETER_SETS[name]
    return {"keygen": cls.generate, "encaps": pub.encapsulate, "decaps": lambda: key.decapsulate(ct),
            "public": len(pub.public_bytes(RAW, serialization.PublicFormat.Raw)),
            "ciphertext": len(ct), "private": p.dk_size}


def scheme_mlkem_ours(name):
    p = ml_kem.PARAMETER_SETS[name]
    ek, dk = ml_kem.keygen(p)
    key, c = ml_kem.encaps(ek, p)
    assert ml_kem.decaps(dk, c, p) == key
    return {"keygen": lambda: ml_kem.keygen(p), "encaps": lambda: ml_kem.encaps(ek, p),
            "decaps": lambda: ml_kem.decaps(dk, c, p),
            "public": len(ek), "ciphertext": len(c), "private": len(dk)}


def scheme_xwing_ours():
    sk, pk = hybrid_kem.keygen()
    ss, ct = hybrid_kem.encaps(pk)
    assert hybrid_kem.decaps(sk, ct) == ss
    return {"keygen": hybrid_kem.keygen, "encaps": lambda: hybrid_kem.encaps(pk),
            "decaps": lambda: hybrid_kem.decaps(sk, ct),
            "public": len(pk), "ciphertext": len(ct), "private": len(sk)}


def build_schemes():
    """(label, implementation, quantum-safe?, factory) in report order."""
    rows = [
        ("RSA-2048", "OpenSSL", "no", lambda: scheme_rsa(2048)),
        ("RSA-3072", "OpenSSL", "no", lambda: scheme_rsa(3072)),
        ("X25519", "OpenSSL", "no", scheme_x25519_openssl),
    ]
    if openssl_mlkem is not None:
        rows += [("ML-KEM-768", "OpenSSL", "yes", lambda: scheme_mlkem_openssl("ML-KEM-768")),
                 ("ML-KEM-1024", "OpenSSL", "yes", lambda: scheme_mlkem_openssl("ML-KEM-1024"))]
    rows += [
        ("X25519", "this project", "no", scheme_x25519_ours),
        ("ML-KEM-512", "this project", "yes", lambda: scheme_mlkem_ours("ML-KEM-512")),
        ("ML-KEM-768", "this project", "yes", lambda: scheme_mlkem_ours("ML-KEM-768")),
        ("ML-KEM-1024", "this project", "yes", lambda: scheme_mlkem_ours("ML-KEM-1024")),
        ("X25519 + ML-KEM-768", "this project", "hybrid", scheme_xwing_ours),
    ]
    return rows


def bench_kems(runs):
    results = []
    for label, impl, pq, factory in build_schemes():
        s = factory()
        keygen_runs = max(3, runs // 3) if label.startswith("RSA") else runs
        row = {"scheme": label, "implementation": impl, "quantum_safe": pq,
               "keygen_ms": timed(s["keygen"], keygen_runs) * 1e3,
               "encaps_ms": timed(s["encaps"], runs) * 1e3,
               "decaps_ms": timed(s["decaps"], runs) * 1e3,
               "public_bytes": s["public"], "ciphertext_bytes": s["ciphertext"],
               "private_bytes": s["private"]}
        results.append(row)
        print(f"  {label:<22} {impl:<13} keygen {row['keygen_ms']:9.3f} ms  "
              f"encaps {row['encaps_ms']:9.3f} ms  decaps {row['decaps_ms']:9.3f} ms", file=sys.stderr)
    return results


# --------------------------------------------------------------- pipelines

def bench_pipelines(runs, size):
    from Algorithms.AES_Hybrid_dec import decrypt_hybrid_file
    from Algorithms.AES_Hybrid_enc import hybrid_encrypt_file
    from Algorithms.AES_Kyber_dec import kyber_aes_decrypt_file
    from Algorithms.AES_Kyber_enc import kyber_aes_encrypt_file
    from Algorithms.AES_XWing_dec import xwing_decrypt_file
    from Algorithms.AES_XWing_enc import xwing_encrypt_file
    from Windows.key_files import generate_key_pair

    old_cwd = os.getcwd()
    results = []
    with tempfile.TemporaryDirectory() as tmp:
        os.chdir(tmp)
        try:
            Path("data.bin").write_bytes(os.urandom(size))
            keys = {kind: generate_key_pair(kind, "Keys") for kind in ("rsa", "mlkem", "hybrid")}
            rsa_priv, rsa_pub = keys["rsa"]
            cases = [
                ("RSA-OAEP + RSA-PSS + AES-256-GCM",
                 lambda: hybrid_encrypt_file(rsa_pub, rsa_priv, "data.bin"),
                 lambda: decrypt_hybrid_file(rsa_priv, rsa_pub, "Encrypted Files/data/data.bin.enc"),
                 "Encrypted Files/data/data.bin.enc"),
                ("ML-KEM-1024 + AES-256-GCM",
                 lambda: kyber_aes_encrypt_file(keys["mlkem"][1], "data.bin"),
                 lambda: kyber_aes_decrypt_file(keys["mlkem"][0], "Encrypted Files/data_MLKEM/data.bin.enc"),
                 "Encrypted Files/data_MLKEM/data.bin.enc"),
                ("X25519 + ML-KEM-768 + AES-256-GCM",
                 lambda: xwing_encrypt_file(keys["hybrid"][1], "data.bin"),
                 lambda: xwing_decrypt_file(keys["hybrid"][0], "Encrypted Files/data_Hybrid/data.bin.enc"),
                 "Encrypted Files/data_Hybrid/data.bin.enc"),
            ]
            for label, enc, dec, path in cases:
                enc_ms = timed(enc, runs) * 1e3
                dec_ms = timed(dec, runs) * 1e3
                assert Path("Decrypted Files/data.bin").read_bytes() == Path("data.bin").read_bytes()
                overhead = Path(path).stat().st_size - size
                results.append({"pipeline": label, "encrypt_ms": enc_ms, "decrypt_ms": dec_ms,
                                "overhead_bytes": overhead})
        finally:
            os.chdir(old_cwd)
    return results


def bench_aes(runs, kib):
    text = "x" * (kib * 1024 - 1)
    key, iv = "0123456789abcdef", "fedcba9876543210"
    ours = timed(lambda: AES.aes_encrypt(text, key, iv), max(3, runs // 5), min_time=0)
    data = text.encode()
    gcm = AESGCM(os.urandom(32))
    nonce = os.urandom(12)
    lib = timed(lambda: gcm.encrypt(nonce, data, None), runs)
    mb = len(data) / 1e6
    return {"kib": kib, "from_scratch_mb_s": mb / ours, "library_gcm_mb_s": mb / lib}


# ------------------------------------------------------------------ output

def cpu_model():
    try:
        for line in Path("/proc/cpuinfo").read_text().splitlines():
            if line.startswith("model name"):
                return line.split(":", 1)[1].strip()
    except OSError:
        pass
    return platform.processor() or "unknown CPU"


def fmt_ms(v):
    if v >= 100:
        return f"{v:.0f} ms"
    if v >= 1:
        return f"{v:.1f} ms"
    return f"{v * 1000:.0f} µs"


def report(kems, pipelines, aes, args):
    now = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d")
    lines = [
        "# Benchmark results",
        "",
        f"Generated by `python benchmarks/bench_kem.py` on {now}: Python {platform.python_version()}, "
        f"cryptography {cryptography.__version__} ({cryptography.hazmat.backends.default_backend().openssl_version_text()}), "
        f"{platform.system()} {platform.machine()}, {cpu_model()}, {os.cpu_count()} logical CPUs. "
        f"Median of {args.runs} runs (RSA key generation: {max(3, args.runs // 3)}).",
        "",
        "## Key establishment",
        "",
        "Time to generate a key pair, to encapsulate a 32-byte secret (RSA: wrap it with OAEP) and to "
        "decapsulate it. Sizes in bytes; RSA public keys as DER SubjectPublicKeyInfo, RSA private keys "
        "as DER PKCS#8, ML-KEM keys in the encoding of FIPS 203, the hybrid private key as its 32-byte seed.",
        "",
        "| Scheme | Implementation | Quantum-safe | Key generation | Encapsulate | Decapsulate "
        "| Public key | Ciphertext | Private key |",
        "| --- | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]
    for r in kems:
        lines.append(f"| {r['scheme']} | {r['implementation']} | {r['quantum_safe']} | {fmt_ms(r['keygen_ms'])} "
                     f"| {fmt_ms(r['encaps_ms'])} | {fmt_ms(r['decaps_ms'])} | {r['public_bytes']} "
                     f"| {r['ciphertext_bytes']} | {r['private_bytes']} |")
    lines += [
        "",
        f"## File pipelines on a {args.file_kib} KiB file",
        "",
        "| Pipeline | Encrypt | Decrypt | Bytes added to the file |",
        "| --- | ---: | ---: | ---: |",
    ]
    for r in pipelines:
        lines.append(f"| {r['pipeline']} | {fmt_ms(r['encrypt_ms'])} | {fmt_ms(r['decrypt_ms'])} "
                     f"| {r['overhead_bytes']} |")
    lines += [
        "",
        f"## Symmetric encryption, {aes['kib']} KiB",
        "",
        "| Implementation | Throughput |",
        "| --- | ---: |",
        f"| This project's from-scratch AES-128-CBC (text mode) | {aes['from_scratch_mb_s']:.3f} MB/s |",
        f"| `cryptography` AES-256-GCM (OpenSSL) | {aes['library_gcm_mb_s']:.0f} MB/s |",
        "",
    ]
    return "\n".join(lines)


def charts(kems, out_dir):
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    colors = ["#257de0", "#f47230", "#00b894"]       # validated categorical slots 1-3
    text, grid = "#191919", "#e6e6e6"
    plt.rcParams.update({"font.size": 10, "axes.edgecolor": grid, "axes.labelcolor": text,
                         "xtick.color": "#666666", "ytick.color": text})
    labels = [f"{r['scheme']} ({r['implementation']})" for r in kems]
    out_dir.mkdir(parents=True, exist_ok=True)

    # 1. time per operation, log scale
    fig, ax = plt.subplots(figsize=(9, 0.62 * len(kems) + 1.4), dpi=150)
    height = 0.26
    for i, (key, name) in enumerate([("keygen_ms", "Key generation"), ("encaps_ms", "Encapsulate / wrap"),
                                     ("decaps_ms", "Decapsulate / unwrap")]):
        ys = [y + (i - 1) * (height + 0.02) for y in range(len(kems))]
        ax.barh(ys, [r[key] for r in kems], height=height, color=colors[i], label=name)
    ax.set_xscale("log")
    ax.set_yticks(range(len(kems)), labels)
    ax.invert_yaxis()
    ax.set_xlabel("milliseconds per operation (log scale, lower is better)")
    ax.grid(axis="x", color=grid, linewidth=0.8)
    ax.set_axisbelow(True)
    for side in ("top", "right", "left"):
        ax.spines[side].set_visible(False)
    ax.legend(loc="lower left", bbox_to_anchor=(0, 1.0), ncol=3, frameon=False)
    ax.set_title("Key establishment: time per operation", loc="left", color=text, fontweight="bold",
                 pad=28)
    fig.tight_layout()
    fig.savefig(out_dir / "bench-time.png")
    plt.close(fig)

    # 2. sizes (implementation-independent: one row per scheme)
    seen, rows = set(), []
    for r in kems:
        if r["scheme"] not in seen:
            seen.add(r["scheme"])
            rows.append(r)
    order = ["RSA-2048", "RSA-3072", "X25519", "ML-KEM-512", "ML-KEM-768", "ML-KEM-1024", "X25519 + ML-KEM-768"]
    rows.sort(key=lambda r: order.index(r["scheme"]))
    fig, ax = plt.subplots(figsize=(9, 0.55 * len(rows) + 1.4), dpi=150)
    height = 0.38
    for i, (key, name) in enumerate([("public_bytes", "Public key"), ("ciphertext_bytes", "Ciphertext")]):
        ys = [y + (i - 0.5) * (height + 0.02) for y in range(len(rows))]
        values = [r[key] for r in rows]
        ax.barh(ys, values, height=height, color=colors[i], label=name)
        for y, v in zip(ys, values):
            ax.text(v + 15, y, str(v), va="center", fontsize=8, color=text)
    ax.set_yticks(range(len(rows)), [r["scheme"] for r in rows])
    ax.invert_yaxis()
    ax.set_xlabel("bytes sent over the network (lower is better)")
    ax.grid(axis="x", color=grid, linewidth=0.8)
    ax.set_axisbelow(True)
    for side in ("top", "right", "left"):
        ax.spines[side].set_visible(False)
    ax.legend(loc="lower left", bbox_to_anchor=(0, 1.0), ncol=2, frameon=False)
    ax.set_title("Key establishment: public key and ciphertext size", loc="left", color=text,
                 fontweight="bold", pad=28)
    fig.tight_layout()
    fig.savefig(out_dir / "bench-sizes.png")
    plt.close(fig)


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--runs", type=int, default=21, help="timed samples per operation")
    parser.add_argument("--file-kib", type=int, default=1024, help="file size for the pipeline benchmark")
    parser.add_argument("--aes-kib", type=int, default=16, help="buffer for the AES comparison")
    parser.add_argument("--out", type=Path, help="also write the Markdown report here")
    parser.add_argument("--json", type=Path, help="also write the raw results as JSON")
    parser.add_argument("--charts", type=Path, help="directory for bench-time.png and bench-sizes.png")
    parser.add_argument("--quick", action="store_true", help="3 runs and small inputs")
    args = parser.parse_args()
    if args.quick:
        args.runs, args.file_kib, args.aes_kib = 3, 64, 2

    print("key establishment ...", file=sys.stderr)
    kems = bench_kems(args.runs)
    print("file pipelines ...", file=sys.stderr)
    pipelines = bench_pipelines(max(3, args.runs // 3), args.file_kib * 1024)
    print("AES ...", file=sys.stderr)
    aes = bench_aes(args.runs, args.aes_kib)

    text = report(kems, pipelines, aes, args)
    print(text)
    if args.out:
        args.out.write_text(text + "\n", encoding="utf-8")
    if args.json:
        args.json.write_text(json.dumps({"kems": kems, "pipelines": pipelines, "aes": aes}, indent=1) + "\n")
    if args.charts:
        charts(kems, args.charts)


if __name__ == "__main__":
    main()
