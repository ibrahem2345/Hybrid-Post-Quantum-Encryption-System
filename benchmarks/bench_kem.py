#!/usr/bin/env python3
"""Benchmark of this project's key-establishment and AES building blocks.

Run from the repository root:

    python benchmarks/bench_kem.py
    python benchmarks/bench_kem.py --runs 50 --aes-kib 64 --out benchmarks/RESULTS.md

Two things are measured and printed as a Markdown report:

1. Key establishment.  RSA-2048 (key generation by the ``cryptography``
   library, then this project's textbook ``rsa_encrypt`` / ``rsa_decrypt`` of
   a 16-byte AES key, as in the RSA + AES pipeline) next to this project's
   Kyber-style KEM with the kyber512, kyber768 and kyber1024 parameters:
   time per operation and the sizes of keys and ciphertexts.
2. Symmetric throughput.  The project's two from-scratch AES-128-CBC
   implementations (text mode and file mode) next to the ``cryptography``
   library's AES-128-CBC on the same buffer, with a check that each produces
   the library's ciphertext.

The code under test is educational Python written for readability.  The
numbers describe this repository only; they say nothing about optimised
implementations, and the Kyber-style KEM is not ML-KEM (FIPS 203).

Only the packages in requirements.txt are needed.  All key and ciphertext
files are created in a temporary directory that is removed at the end, and
nothing is written to the repository unless ``--out FILE`` is given.
"""
import argparse
import base64
import collections
import datetime
import os
import platform
import shlex
import statistics
import subprocess
import sys
import tempfile
import textwrap
import time
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
# Importing the project must not leave __pycache__ directories in the repository.
sys.dont_write_bytecode = True
sys.path.insert(0, str(REPO_ROOT))

import cryptography  # noqa: E402
import numpy  # noqa: E402
from cryptography.hazmat.primitives import padding, serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import rsa  # noqa: E402
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes  # noqa: E402

from Algorithms import AES, AES_file, AESdec, AESdec_file  # noqa: E402
from Algorithms import Kyber_module as kyber  # noqa: E402
from Algorithms.rsa_function import rsa_decrypt, rsa_encrypt  # noqa: E402

KYBER_PARAMETER_SETS = ("kyber512", "kyber768", "kyber1024")

# Sizes in bytes that FIPS 203 specifies for ML-KEM, in the order
# (name, encapsulation key, decapsulation key, ciphertext, shared secret).
# With k, du and dv taken from the parameter set they are 384*k + 32,
# 768*k + 96 and 32*(du*k + dv).  They are quoted for reference only: nothing
# in this script implements or measures ML-KEM.
FIPS203_SIZES = {
    "kyber512": ("ML-KEM-512", 800, 1632, 768, 32),
    "kyber768": ("ML-KEM-768", 1184, 2400, 1088, 32),
    "kyber1024": ("ML-KEM-1024", 1568, 3168, 1568, 32),
}

# Keys of the per-run measurements that feed the size table, in column order.
SIZE_COLUMNS = ("public_size", "private_size", "ciphertext_size", "secret_size")
TEXT_WIDTH = 100            # line width of the prose in the report

RSA_BITS = 2048
RSA_PUBLIC_EXPONENT = 65537
AES_KEY_BYTES = 16
# A call that takes well under a millisecond is repeated until one timed run
# lasts about this long, and the average per call is recorded.
FAST_CALL_TARGET_SECONDS = 0.02
FAST_CALL_LIMIT = 1000


# ---------------------------------------------------------------- timing helpers

def timed(func, repeat=1):
    """Call func() `repeat` times; return (last result, seconds per call)."""
    result = None
    start = time.perf_counter()
    for _ in range(repeat):
        result = func()
    return result, (time.perf_counter() - start) / repeat


def repeats_for(func):
    """Number of calls of a fast function that one timed run should contain."""
    timed(func)                                   # the first call may include one-off costs
    _, seconds = timed(func)
    return max(1, min(FAST_CALL_LIMIT, int(FAST_CALL_TARGET_SECONDS / max(seconds, 1e-9))))


def collect(cycle, runs):
    """Call cycle() once as a discarded warm-up, then `runs` times.

    cycle() returns a dict of measurements; the result maps each name to the
    list of its values over the runs.
    """
    cycle()
    samples = collections.defaultdict(list)
    for _ in range(runs):
        for name, value in cycle().items():
            samples[name].append(value)
    return samples


def progress(message):
    print(message, file=sys.stderr, flush=True)


# ---------------------------------------------------------------- key establishment

def bench_rsa(runs, workdir):
    """RSA-2048: library key generation, then the project's textbook RSA on an AES key."""
    public_path = os.path.join(workdir, "rsa_public.pem")
    private_path = os.path.join(workdir, "rsa_private.pem")

    def generate():
        return rsa.generate_private_key(public_exponent=RSA_PUBLIC_EXPONENT, key_size=RSA_BITS)

    def store(key):
        """Write the pair in the PEM formats of the application's key-generation dialog."""
        with open(private_path, "wb") as f:
            f.write(key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.TraditionalOpenSSL,
                encryption_algorithm=serialization.NoEncryption()))
        with open(public_path, "wb") as f:
            f.write(key.public_key().public_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PublicFormat.SubjectPublicKeyInfo))

    def load_public():
        with open(public_path, "rb") as f:
            return serialization.load_pem_public_key(f.read()).public_numbers()

    def load_private():
        with open(private_path, "rb") as f:
            return serialization.load_pem_private_key(f.read(), password=None).private_numbers()

    numbers = generate().public_key().public_numbers()
    wrap_repeat = repeats_for(lambda: rsa_encrypt(os.urandom(AES_KEY_BYTES), numbers.e, numbers.n))

    def cycle():
        key, keygen_seconds = timed(generate)
        store(key)
        # The RSA + AES pipeline reads e, n and d from the PEM files in the same way.
        public, load_public_seconds = timed(load_public)
        private, load_private_seconds = timed(load_private)
        aes_key = os.urandom(AES_KEY_BYTES)
        wrapped, wrap_seconds = timed(lambda: rsa_encrypt(aes_key, public.e, public.n), wrap_repeat)
        unwrapped, unwrap_seconds = timed(
            lambda: rsa_decrypt(wrapped, private.d, private.public_numbers.n))
        return {
            "keygen": keygen_seconds,
            "encaps": wrap_seconds,
            "decaps": unwrap_seconds,
            "load_public": load_public_seconds,
            "load_private": load_private_seconds,
            "public_size": len(key.public_key().public_bytes(
                encoding=serialization.Encoding.DER,
                format=serialization.PublicFormat.SubjectPublicKeyInfo)),
            "private_size": len(key.private_bytes(
                encoding=serialization.Encoding.DER,
                format=serialization.PrivateFormat.TraditionalOpenSSL,
                encryption_algorithm=serialization.NoEncryption())),
            "public_pem_size": os.path.getsize(public_path),
            "private_pem_size": os.path.getsize(private_path),
            "ciphertext_size": len(wrapped),
            "secret_size": len(aes_key),
            "agreed": unwrapped == aes_key,
        }

    samples = collect(cycle, runs)
    samples["wrap_repeat"] = wrap_repeat
    return samples


def bench_kyber(name, runs, workdir):
    """The project's Kyber-style KEM through its file-based API."""
    params = getattr(kyber.KyberParams, name)()
    public_path = os.path.join(workdir, f"{name}_public.key")
    private_path = os.path.join(workdir, f"{name}_private.key")
    ciphertext_path = os.path.join(workdir, f"{name}.ct")

    def cycle():
        _, keygen_seconds = timed(lambda: kyber.keygen(public_path, private_path, params))
        (ciphertext, sender_secret), encaps_seconds = timed(
            lambda: kyber.encapsulate(public_path, params))
        # decapsulate() expects a file holding the Base64 form of the ciphertext,
        # which is how the Kyber pipeline of the application stores it.
        with open(ciphertext_path, "wb") as f:
            f.write(base64.b64encode(ciphertext))
        receiver_secret, decaps_seconds = timed(
            lambda: kyber.decapsulate(private_path, ciphertext_path, params))
        return {
            "keygen": keygen_seconds,
            "encaps": encaps_seconds,
            "decaps": decaps_seconds,
            "public_size": os.path.getsize(public_path),
            "private_size": os.path.getsize(private_path),
            "ciphertext_size": len(ciphertext),
            "secret_size": len(sender_secret),
            "agreed": sender_secret == receiver_secret,
        }

    return collect(cycle, runs)


# ---------------------------------------------------------------- symmetric throughput

def library_encrypt(data, key, iv):
    padder = padding.PKCS7(128).padder()
    encryptor = Cipher(algorithms.AES(key), modes.CBC(iv)).encryptor()
    return encryptor.update(padder.update(data) + padder.finalize()) + encryptor.finalize()


def library_decrypt(ciphertext, key, iv):
    decryptor = Cipher(algorithms.AES(key), modes.CBC(iv)).decryptor()
    unpadder = padding.PKCS7(128).unpadder()
    return unpadder.update(decryptor.update(ciphertext) + decryptor.finalize()) + unpadder.finalize()


def text_mode_encrypt(data, key, iv):
    return AES.aes_encrypt1(AES.pkcs7_pad(data), key, iv)


# (label, encrypt, decrypt).  Every function maps bytes to bytes, adds or
# removes PKCS#7 padding and leaves out the Base64 step of the application.
AES_IMPLEMENTATIONS = (
    ("This project, text mode (`AES.py`, `AESdec.py`)",
     text_mode_encrypt, AESdec.aes_decrypt_cbc),
    ("This project, file mode (`AES_file.py`, `AESdec_file.py`)",
     AES_file.aes_cbc_encrypt, AESdec_file.aes_cbc_decrypt),
    ("`cryptography` library", library_encrypt, library_decrypt),
)


def bench_aes(size, runs):
    """Encrypt and decrypt one random buffer with every implementation."""
    data = os.urandom(size)
    key = os.urandom(AES_KEY_BYTES)
    iv = os.urandom(16)
    reference = library_encrypt(data, key, iv)

    results = []
    for label, encrypt, decrypt in AES_IMPLEMENTATIONS:
        progress(f"  {label.replace('`', '')} ...")
        is_library = encrypt is library_encrypt
        # One untimed pass: warm-up and correctness check.
        ciphertext, seconds = timed(lambda: encrypt(data, key, iv))
        round_trip = decrypt(ciphertext, key, iv) == data
        repeat = 1
        if seconds < FAST_CALL_TARGET_SECONDS:
            repeat = repeats_for(lambda: encrypt(data, key, iv))
        results.append({
            "label": label,
            "encrypt": [timed(lambda: encrypt(data, key, iv), repeat)[1] for _ in range(runs)],
            "decrypt": [timed(lambda: decrypt(ciphertext, key, iv), repeat)[1] for _ in range(runs)],
            "round_trip": round_trip,
            "matches_library": None if is_library else ciphertext == reference,
            "repeat": repeat,
        })
    return results


# ---------------------------------------------------------------- environment

def cpu_description():
    """CPU model name and whether the CPU reports running under a hypervisor."""
    model, virtual = "", False
    try:
        with open("/proc/cpuinfo", encoding="utf-8", errors="replace") as f:
            for line in f:
                field, _, value = line.partition(":")
                field = field.strip().lower()
                if field == "model name" and not model:
                    model = value.strip()
                elif field == "flags":
                    virtual = "hypervisor" in value.split()
                    break
    except OSError:
        pass
    if not model and sys.platform == "darwin":
        try:
            model = subprocess.run(["sysctl", "-n", "machdep.cpu.brand_string"], capture_output=True,
                                   text=True, timeout=5, check=False).stdout.strip()
        except (OSError, subprocess.SubprocessError):
            pass
    return model or platform.processor() or platform.machine() or "unknown", virtual


def total_memory_gib():
    try:
        return os.sysconf("SC_PHYS_PAGES") * os.sysconf("SC_PAGE_SIZE") / 2 ** 30
    except (AttributeError, ValueError, OSError):
        return None


def openssl_version():
    try:
        from cryptography.hazmat.backends.openssl.backend import backend
        return backend.openssl_version_text()
    except Exception:  # an optional detail; never fail the benchmark over it
        return ""


def environment_rows():
    model, virtual = cpu_description()
    cpu = f"{model}, {os.cpu_count()} logical CPUs"
    if virtual:
        cpu += ", virtual machine"
    crypto = f"cryptography {cryptography.__version__}"
    if openssl_version():
        crypto += f" ({openssl_version()})"
    rows = [
        ["Python", f"{platform.python_implementation()} {platform.python_version()}"],
        ["Platform", platform.platform()],
        ["CPU", cpu],
    ]
    memory = total_memory_gib()
    if memory is not None:
        rows.append(["Memory", f"{memory:.1f} GiB"])
    rows.append(["Libraries", f"numpy {numpy.__version__}, {crypto}"])
    return rows


# ---------------------------------------------------------------- report

def fmt(value):
    """Three significant digits, without exponent notation."""
    if value <= 0:
        return "0"
    decimals = 0
    while decimals < 9 and value < 10 ** (2 - decimals):
        decimals += 1
    return f"{value:.{decimals}f}"


def median_and_min_ms(seconds):
    return [fmt(statistics.median(seconds) * 1000), fmt(min(seconds) * 1000)]


def median_ms(seconds):
    return fmt(statistics.median(seconds) * 1000)


def size_range(sizes):
    low, high = min(sizes), max(sizes)
    return str(low) if low == high else f"{low}-{high}"


def paragraph(text, initial_indent="", subsequent_indent=""):
    """Re-flow prose to TEXT_WIDTH.  Words are never split: Markdown would show a space there."""
    return textwrap.fill(" ".join(text.split()), width=TEXT_WIDTH, break_on_hyphens=False,
                         break_long_words=False, initial_indent=initial_indent,
                         subsequent_indent=subsequent_indent)


def bullet(text):
    return paragraph(text, initial_indent="- ", subsequent_indent="  ")


def count(number, noun):
    return f"{number} {noun}" if number == 1 else f"{number} {noun}s"


def markdown_table(header, rows, numeric_from=1):
    """A Markdown table with padded cells; columns from `numeric_from` on are right-aligned."""
    table = [list(map(str, header))] + [list(map(str, row)) for row in rows]
    widths = [max(4, max(len(row[i]) for row in table)) for i in range(len(header))]

    def line(cells):
        padded = [cell.rjust(widths[i]) if i >= numeric_from else cell.ljust(widths[i])
                  for i, cell in enumerate(cells)]
        return "| " + " | ".join(padded) + " |"

    rule = ["-" * (widths[i] - 1) + ":" if i >= numeric_from else "-" * widths[i]
            for i in range(len(header))]
    return "\n".join([line(table[0]), "| " + " | ".join(rule) + " |"]
                     + [line(row) for row in table[1:]])


def kyber_label(name):
    return f"Kyber-style KEM, {name} parameters (this project)"


def render_header(command_line_arguments, elapsed_seconds):
    command = shlex.join(["python", "benchmarks/bench_kem.py"] + command_line_arguments)
    return [
        "# Benchmark results",
        "",
        f"Date: {datetime.date.today().isoformat()}",
        "",
        "Command, run from the repository root:",
        "",
        f"    {command}",
        "",
        paragraph("""
            **Read this first.** These numbers describe the educational code of this repository
            on one machine. The Kyber-style KEM and the project's AES spend most of their time in
            interpreted Python loops written for readability, without optimisation and without
            constant-time behaviour, whereas the RSA row runs compiled code (OpenSSL for key
            generation, CPython's built-in big-integer `pow` for wrap and unwrap). The timings
            therefore say nothing about optimised production implementations of RSA, ML-KEM or
            AES and must not be read as a comparison of the algorithms themselves. The Kyber-style
            KEM is not ML-KEM (FIPS 203): it deviates from the standard and is not interoperable
            with it, and the names kyber512, kyber768 and kyber1024 only identify the parameters
            it uses. No security level is claimed for it, so the rows are not matched in strength.
            The RSA wrap and unwrap are textbook RSA without padding."""),
        "",
        "## Environment",
        "",
        markdown_table(["Item", "Value"], environment_rows(), numeric_from=2),
        "",
        paragraph(f"""
            Timer: `time.perf_counter`, one process, one operation at a time. Every figure is the
            median or the minimum over the stated number of runs, after one untimed warm-up run.
            A call that takes well under a millisecond is repeated inside each run and averaged.
            The whole benchmark took {elapsed_seconds:.0f} s."""),
        "",
    ]


def render_key_establishment(runs, kem):
    rsa_samples = kem["rsa"]
    rows = [("RSA-2048 (library key generation, textbook wrap and unwrap)", rsa_samples)]
    rows += [(kyber_label(name), kem[name]) for name in KYBER_PARAMETER_SETS]
    checks = sum(len(samples["agreed"]) for samples in kem.values())
    passed = sum(sum(samples["agreed"]) for samples in kem.values())

    timing_table = markdown_table(
        ["Scheme", "Key generation median (ms)", "min (ms)", "Encapsulate / wrap median (ms)",
         "min (ms)", "Decapsulate / unwrap median (ms)", "min (ms)"],
        [[label] + median_and_min_ms(samples["keygen"]) + median_and_min_ms(samples["encaps"])
         + median_and_min_ms(samples["decaps"]) for label, samples in rows])

    size_rows = [["RSA-2048 (keys in DER encoding)"]
                 + [size_range(rsa_samples[column]) for column in SIZE_COLUMNS]]
    for name in KYBER_PARAMETER_SETS:
        size_rows.append([kyber_label(name)]
                         + [size_range(kem[name][column]) for column in SIZE_COLUMNS])
        reference = FIPS203_SIZES[name]
        size_rows.append([f"*{reference[0]}, FIPS 203 (reference value, not measured)*"]
                         + [f"*{value}*" for value in reference[1:]])
    size_table = markdown_table(
        ["Scheme", "Public key (bytes)", "Private key (bytes)", "Ciphertext / wrapped key (bytes)",
         "Secret carried (bytes)"], size_rows)

    return [
        "## 1. Key establishment",
        "",
        f"Time per operation, {count(runs, 'run')}, a new key pair in every run.",
        "",
        timing_table,
        "",
        "What is timed:",
        "",
        bullet(f"""
            RSA-2048 key generation is `rsa.generate_private_key(public_exponent={RSA_PUBLIC_EXPONENT},
            key_size={RSA_BITS})` of the `cryptography` library, the call the application's
            key-generation dialog makes. Its time varies from run to run because it searches for
            random primes."""),
        bullet(f"""
            RSA wrap and unwrap are this project's `rsa_function.rsa_encrypt` and `rsa_decrypt` of
            a random {AES_KEY_BYTES}-byte AES key, as in the RSA + AES pipeline: one modular
            exponentiation with Python's built-in `pow`, with the full private exponent for the
            unwrap (no CRT). The wrap was called {rsa_samples['wrap_repeat']} times per run and
            averaged."""),
        bullet(f"""
            Loading the PEM key files, which the RSA + AES pipeline does before each of these
            operations, is not included. Measured separately in the same runs, it took a median of
            {median_ms(rsa_samples['load_public'])} ms for the public key and
            {median_ms(rsa_samples['load_private'])} ms for the private key."""),
        bullet("""
            The Kyber-style rows are `Kyber_module.keygen`, `encapsulate` and `decapsulate`. The
            module only offers a file-based API, so these figures include writing or reading the
            key and ciphertext files in a temporary directory. The application uses the kyber1024
            parameters."""),
        bullet(f"""
            In every run both sides were compared: {passed} of {checks} runs ended with the same
            secret on both sides."""),
        "",
        "Sizes:",
        "",
        size_table,
        "",
        bullet("""
            The rows in italics are the sizes that FIPS 203 specifies for ML-KEM (encapsulation
            key, decapsulation key, ciphertext, shared secret). They are quoted for comparison and
            were not measured; nothing in this repository implements ML-KEM."""),
        bullet("""
            The Kyber-style sizes are those of the key files written by `keygen` and of the
            ciphertext returned by `encapsulate`. The ciphertext is larger than an ML-KEM
            ciphertext because `KyberCiphertext.to_bytes` stores every coefficient in 12 bits,
            although the coefficients were compressed to du or dv bits; ML-KEM packs them into du
            and dv bits."""),
        bullet(f"""
            The RSA key sizes are DER encodings (SubjectPublicKeyInfo and PKCS#1 RSAPrivateKey); a
            range means that the length differed between key pairs. The application stores the
            same keys as PEM text files of {size_range(rsa_samples['public_pem_size'])} and
            {size_range(rsa_samples['private_pem_size'])} bytes."""),
        bullet("""
            The RSA row carries a 16-byte AES-128 key chosen by the sender; the KEM rows produce a
            32-byte shared secret, which the Kyber pipeline uses as an AES-256 key."""),
        "",
    ]


def render_symmetric(size, runs, aes):
    rows = []
    for result in aes:
        row = [result["label"]]
        for direction in ("encrypt", "decrypt"):
            throughput = size / statistics.median(result[direction]) / 1e6
            row += median_and_min_ms(result[direction]) + [fmt(throughput)]
        row.append({None: "reference", True: "yes", False: "no"}[result["matches_library"]])
        rows.append(row)

    out = [
        "## 2. Symmetric throughput",
        "",
        paragraph(f"""
            AES-128-CBC with PKCS#7 padding on one buffer of {size} random bytes
            ({size // 1024} KiB), {count(runs, 'run')}. Throughput is the buffer size divided by
            the median time (1 MB = 10^6 bytes)."""),
        "",
        markdown_table(["Implementation", "Encrypt median (ms)", "min (ms)", "MB/s",
                        "Decrypt median (ms)", "min (ms)", "MB/s", "Same ciphertext as library"], rows),
        "",
        bullet("""
            The same key, IV and buffer are used for every row. Padding is included; the Base64
            encoding that the application applies to its output is not."""),
        bullet("""
            Text mode is timed through `AES.aes_encrypt1` (after `AES.pkcs7_pad`) and
            `AESdec.aes_decrypt_cbc`, file mode through `AES_file.aes_cbc_encrypt` and
            `AESdec_file.aes_cbc_decrypt`. Both expand the key again for every block and multiply
            in GF(2^8) bit by bit."""),
    ]
    own = [result for result in aes if result["matches_library"] is not None]
    if own and all(result["matches_library"] and result["round_trip"] for result in own):
        out.append(bullet("""
            Each from-scratch implementation produced exactly the library's ciphertext for this
            key, IV and buffer, and its own decryption restored the buffer."""))
    for result in aes:
        if result["matches_library"] is None and result["repeat"] > 1:
            out.append(bullet(f"""
                The library call was repeated {result['repeat']} times per run and averaged."""))
        if result["matches_library"] is False:
            note = f"""{result['label']}: its ciphertext differs from the library's for the same
                       key, IV and data, so it is not standard AES-128-CBC."""
            if result["round_trip"]:
                note += " Its own decryption restored the buffer."
            out.append(bullet(note))
        if not result["round_trip"]:
            out.append(bullet(f"{result['label']}: decryption did NOT restore the original buffer."))
    return out


def render_report(args, command_line_arguments, kem, aes, elapsed_seconds):
    lines = (render_header(command_line_arguments, elapsed_seconds)
             + render_key_establishment(args.runs, kem)
             + render_symmetric(args.aes_kib * 1024, args.aes_runs, aes))
    return "\n".join(lines) + "\n"


# ---------------------------------------------------------------- command line

def positive_int(text):
    value = int(text)
    if value < 1:
        raise argparse.ArgumentTypeError("must be at least 1")
    return value


def parse_arguments(argv=None):
    parser = argparse.ArgumentParser(
        description="Benchmark this project's key establishment (RSA-2048 with textbook wrap/unwrap "
                    "versus the educational Kyber-style KEM) and its from-scratch AES-128-CBC "
                    "against the cryptography library. Prints a Markdown report.",
        epilog="The code under test is educational; the timings say nothing about optimised "
               "implementations, and the Kyber-style KEM is not ML-KEM (FIPS 203).")
    parser.add_argument("--runs", type=positive_int, default=30, metavar="N",
                        help="timed runs per scheme in the key-establishment table (default: 30)")
    parser.add_argument("--aes-runs", type=positive_int, default=5, metavar="N",
                        help="timed runs per AES implementation (default: 5)")
    parser.add_argument("--aes-kib", type=positive_int, default=32, metavar="KIB",
                        help="size of the AES test buffer in KiB (default: 32); the from-scratch "
                             "cipher handles some tens of KiB per second")
    parser.add_argument("--out", metavar="FILE",
                        help="also write the Markdown report to FILE")
    args = parser.parse_args(argv)
    if args.out and not os.path.isdir(os.path.dirname(os.path.abspath(args.out))):
        parser.error(f"the directory of --out does not exist: {args.out}")
    return args


def main(argv=None):
    command_line_arguments = sys.argv[1:] if argv is None else list(argv)
    args = parse_arguments(command_line_arguments)
    started = time.perf_counter()

    kem = {}
    with tempfile.TemporaryDirectory(prefix="bench_kem_") as workdir:
        progress(f"[1/2] key establishment, {args.runs} runs per scheme")
        progress("  RSA-2048 ...")
        kem["rsa"] = bench_rsa(args.runs, workdir)
        for name in KYBER_PARAMETER_SETS:
            progress(f"  Kyber-style KEM, {name} ...")
            kem[name] = bench_kyber(name, args.runs, workdir)

    progress(f"[2/2] AES-128-CBC, {args.aes_kib} KiB, {args.aes_runs} runs per implementation")
    aes = bench_aes(args.aes_kib * 1024, args.aes_runs)

    report = render_report(args, command_line_arguments, kem, aes, time.perf_counter() - started)
    sys.stdout.write(report)
    if args.out:
        with open(args.out, "w", encoding="utf-8", newline="\n") as f:
            f.write(report)
        progress(f"report written to {args.out}")

    failed = [name for name, samples in kem.items() if not all(samples["agreed"])]
    failed += [result["label"] for result in aes if not result["round_trip"]]
    if failed:
        progress("ERROR: a round-trip check failed for: " + ", ".join(failed))
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
