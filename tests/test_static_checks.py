"""Fast checks that need neither a display nor an installed Tkinter.

1. Every Python file in the repository compiles.
2. No credential is hard-coded: the IBM Quantum token and instance name are
   read from the environment, and no long string literal is bound to a name
   such as "token", "password" or "api_key" anywhere in the sources.
3. The file-transfer protocol helpers stay free of Tkinter.
4. The logic of the two GUI windows that talk to the simulator and to the
   network is exercised without opening a window: the methods are called on
   small stand-in objects instead of real windows. When Tkinter is not
   installed, placeholder modules are used for the import.
"""
import ast
import contextlib
import importlib
import io
import math
import os
import re
import socket
import sys
import threading
import time
import types
import zipfile
from pathlib import Path
from unittest.mock import MagicMock

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
SKIPPED_DIRS = {"venv", "env", "build", "dist", "__pycache__", "node_modules", "site-packages"}


def python_files():
    files = []
    for path in sorted(REPO_ROOT.rglob("*.py")):
        parts = path.relative_to(REPO_ROOT).parts[:-1]
        if any(part.startswith(".") or part in SKIPPED_DIRS for part in parts):
            continue
        files.append(path)
    return files


PYTHON_FILES = python_files()
FILE_IDS = [path.relative_to(REPO_ROOT).as_posix() for path in PYTHON_FILES]


def parse(relative_path):
    path = REPO_ROOT / relative_path
    return ast.parse(path.read_bytes(), filename=str(path))


# ---------------------------------------------------------------- 1. compilation

def test_the_project_sources_are_found():
    for expected in ("main.py", "CONFIG.py", "Windows/attack_gui.py", "Windows/send_recive.py",
                     "Windows/transfer_utils.py", "Algorithms/quantum_shor.py"):
        assert expected in FILE_IDS


@pytest.mark.parametrize("path", PYTHON_FILES, ids=FILE_IDS)
def test_source_file_compiles(path):
    compile(path.read_bytes(), str(path), "exec", dont_inherit=True)


# ---------------------------------------------------------------- 2. no hard-coded credentials

# Names that hold credentials. "secret" alone is not listed: Kyber secret keys and
# shared secrets are legitimate names for test vectors in this project.
SECRET_NAME = re.compile(r"token|passw|api_?key|credential", re.IGNORECASE)
MIN_SECRET_LENGTH = 20


def looks_like_a_secret(node):
    """True for a string literal of 20 or more characters without whitespace."""
    if not isinstance(node, ast.Constant) or not isinstance(node.value, (str, bytes)):
        return False
    value = node.value
    return len(value) >= MIN_SECRET_LENGTH and len(value.split()) == 1 and value == value.strip()


def bind(target, value):
    """(name, value node) pairs of an assignment; tuples are matched element by element."""
    if isinstance(target, ast.Name):
        return [(target.id, value)]
    if isinstance(target, ast.Attribute):
        return [(target.attr, value)]
    if isinstance(target, (ast.Tuple, ast.List)):
        if isinstance(value, (ast.Tuple, ast.List)) and len(value.elts) == len(target.elts):
            return [pair for sub_target, sub_value in zip(target.elts, value.elts)
                    for pair in bind(sub_target, sub_value)]
    return []


def hard_coded_secrets(tree):
    """(line, name) for every secret-looking literal bound to a secret-looking name."""
    bindings = []          # (name, value node)
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign):
            for target in node.targets:
                bindings += bind(target, node.value)
        elif isinstance(node, (ast.AnnAssign, ast.NamedExpr)) and node.value is not None:
            bindings += bind(node.target, node.value)
        elif isinstance(node, ast.keyword) and node.arg:
            bindings.append((node.arg, node.value))
        elif isinstance(node, ast.arguments):
            positional = node.posonlyargs + node.args
            defaults = [None] * (len(positional) - len(node.defaults)) + list(node.defaults)
            for arg, default in zip(positional + node.kwonlyargs, defaults + list(node.kw_defaults)):
                if default is not None:
                    bindings.append((arg.arg, default))
        elif isinstance(node, ast.Dict):
            for key, value in zip(node.keys, node.values):
                if isinstance(key, ast.Constant) and isinstance(key.value, str):
                    bindings.append((key.value, value))
    return sorted((value.lineno, name) for name, value in bindings
                  if SECRET_NAME.search(name) and looks_like_a_secret(value))


@pytest.mark.parametrize("template", [
    "ibm_token = {secret!r}\n",
    "self.API_KEY: str = {secret!r}\n",
    "service = QiskitRuntimeService(channel='c', token={secret!r})\n",
    "def connect(password={secret!r}):\n    pass\n",
    "def connect(*, auth_token={secret!r}):\n    pass\n",
    "config = {{'api_key': {secret!r}}}\n",
    "user, token = 'someone', {secret!r}\n",
])
def test_the_detector_finds_hard_coded_secrets(template):
    secret = "A1b2C3d4" * 5      # built at run time: 40 characters, no whitespace
    source = template.format(secret=secret)
    assert len(hard_coded_secrets(ast.parse(source))) == 1


@pytest.mark.parametrize("source", [
    "ibm_token = os.environ.get('IBM_QUANTUM_TOKEN', '').strip()\n",
    "ibm_token = None\n",
    "token_variable = 'IBM_QUANTUM_TOKEN'\n",
    "token_help = 'Set the IBM_QUANTUM_TOKEN environment variable first.'\n",
    "digest = '9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08'\n",
    "shared_secret_hex = '9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08'\n",
    "quantum_shor(n, use_ibm_hardware=True, ibm_token=ibm_token)\n",
])
def test_the_detector_accepts_harmless_code(source):
    assert hard_coded_secrets(ast.parse(source)) == []


@pytest.mark.parametrize("path", PYTHON_FILES, ids=FILE_IDS)
def test_no_hard_coded_secret(path):
    tree = ast.parse(path.read_bytes(), filename=str(path))
    assert hard_coded_secrets(tree) == []


def uses_environment(node, variable):
    """True if the expression reads `variable` through os.environ or os.getenv."""
    reads_os = any(
        isinstance(sub, ast.Attribute) and sub.attr in ("environ", "getenv")
        and isinstance(sub.value, ast.Name) and sub.value.id == "os"
        for sub in ast.walk(node))
    names_variable = any(isinstance(sub, ast.Constant) and sub.value == variable
                         for sub in ast.walk(node))
    return reads_os and names_variable


def test_ibm_token_is_read_from_the_environment():
    tree = parse("Windows/attack_gui.py")
    values = [value for node in ast.walk(tree) if isinstance(node, ast.Assign)
              for target in node.targets
              for name, value in bind(target, node.value) if name == "ibm_token"]
    assert len(values) == 1
    assert uses_environment(values[0], "IBM_QUANTUM_TOKEN")


def test_ibm_instance_is_read_from_the_environment():
    tree = parse("Algorithms/quantum_shor.py")
    calls = [node for node in ast.walk(tree)
             if isinstance(node, ast.Call) and getattr(node.func, "id", "") == "QiskitRuntimeService"]
    assert len(calls) == 1
    keywords = {keyword.arg: keyword.value for keyword in calls[0].keywords}
    assert uses_environment(keywords["instance"], "IBM_QUANTUM_INSTANCE")
    # the token is passed in by the caller, never written here
    assert isinstance(keywords["token"], ast.Name)


# ---------------------------------------------------------------- 3. Tkinter-free helpers

@pytest.mark.parametrize("relative_path", ["Windows/transfer_utils.py", "CONFIG.py"])
def test_protocol_helpers_do_not_import_tkinter(relative_path):
    imported = set()
    for node in ast.walk(parse(relative_path)):
        if isinstance(node, ast.Import):
            imported.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            imported.add(node.module or "")
    assert not [name for name in imported if name.split(".")[0].lower() == "tkinter"]


# ---------------------------------------------------------------- 4. GUI logic without a window

TK_MODULES = ("tkinter", "tkinter.ttk", "tkinter.filedialog", "tkinter.messagebox",
              "tkinter.scrolledtext", "tkinter.simpledialog")
GUI_MODULES = ("Windows.attack_gui", "Windows.send_recive")


def placeholder_tkinter():
    """Stand-ins for the tkinter modules, used only when Tkinter is not installed."""
    def make(name):
        module = types.ModuleType(name)

        def module_getattr(attribute):
            if attribute.startswith("__"):
                raise AttributeError(attribute)
            return MagicMock(name=f"{name}.{attribute}")

        module.__getattr__ = module_getattr
        return module

    modules = {name: make(name) for name in TK_MODULES}
    root = modules["tkinter"]
    root.Tk = type("Tk", (), {})
    root.Toplevel = type("Toplevel", (), {})
    for name, module in modules.items():
        if "." in name:
            setattr(root, name.split(".")[1], module)
    return modules


@pytest.fixture(scope="module")
def gui():
    """The two GUI modules under test, imported without creating any window."""
    try:
        importlib.import_module("tkinter")
        placeholders = {}
    except ImportError:
        placeholders = placeholder_tkinter()

    saved = {name: sys.modules.get(name) for name in TK_MODULES + GUI_MODULES}
    if placeholders:
        for name in GUI_MODULES:
            sys.modules.pop(name, None)
        sys.modules.update(placeholders)
    try:
        yield types.SimpleNamespace(
            attack=importlib.import_module("Windows.attack_gui"),
            transfer=importlib.import_module("Windows.send_recive"))
    finally:
        if placeholders:
            # leave no trace of the placeholders for other test modules
            package = sys.modules.get("Windows")
            for name in TK_MODULES + GUI_MODULES:
                sys.modules.pop(name, None)
                if saved[name] is not None:
                    sys.modules[name] = saved[name]
                elif name in GUI_MODULES and package is not None:
                    vars(package).pop(name.split(".")[1], None)


def semiprime(bits):
    """An RSA modulus of exactly `bits` bits from the project's own key generator."""
    from Algorithms.rsa_module import generate_rsa_keys
    (_, n), _ = generate_rsa_keys(bits)
    assert n.bit_length() == bits
    return n


class FakeAttackWindow:
    """Stands in for ShorRSAApp: holds a key and collects the result messages."""

    def __init__(self, n):
        self.public_key = (3, n)
        self.results = []

    def update_attack_results(self, text):
        self.results.append(text)


@pytest.fixture
def no_quantum(gui, monkeypatch):
    """Replace quantum_shor in the window module by a recorder."""
    calls = []

    def fake_quantum_shor(n, **kwargs):
        calls.append((n, kwargs))
        return 1, n

    monkeypatch.setattr(gui.attack, "quantum_shor", fake_quantum_shor)
    return calls


# --- key size limits of the Shor window

def test_qubit_count_and_ibm_limit_match_quantum_shor(gui):
    """quantum_shor checks the qubit count first, so its errors reveal its numbers."""
    from Algorithms.quantum_shor import quantum_shor

    ten_bit, nine_bit = 23 * 29, 13 * 23
    assert (ten_bit.bit_length(), nine_bit.bit_length()) == (10, 9)

    with pytest.raises(ValueError) as too_wide:
        quantum_shor(ten_bit, use_ibm_hardware=True)
    assert str(too_wide.value) == (f"Total qubits ({gui.attack.shor_qubits(ten_bit)}) exceed "
                                   f"max allowed ({gui.attack.MAX_IBM_QUBITS})")

    # 27 qubits pass that check; without a token the next check stops the call
    assert gui.attack.shor_qubits(nine_bit) == 27 <= gui.attack.MAX_IBM_QUBITS
    with pytest.raises(ValueError, match="token required"):
        quantum_shor(nine_bit, use_ibm_hardware=True)


@pytest.mark.parametrize("bits", range(4, 17))
def test_size_guard_for_every_key_size(gui, bits):
    attack = gui.attack
    n = semiprime(bits)
    assert attack.shor_qubits(n) == 3 * bits == 3 * math.ceil(math.log2(n))

    simulator = attack.quantum_size_error(n, attack.MAX_SIMULATOR_QUBITS, "the local simulator")
    hardware = attack.quantum_size_error(n, attack.MAX_IBM_QUBITS, "the IBM hardware attack")

    assert (simulator is None) == (bits <= 8)
    assert (hardware is None) == (bits <= 9)
    if simulator is not None:
        assert "the local simulator" in simulator
        assert f"({bits} bits)" in simulator and f"{3 * bits} qubits" in simulator
        assert "keys of up to 8 bits" in simulator
        assert "Classical Shor Attack" in simulator
    if hardware is not None:
        assert "keys of up to 9 bits" in hardware


def test_key_size_constants(gui):
    assert gui.attack.MAX_KEY_BITS == 16
    assert gui.attack.MAX_SIMULATOR_QUBITS == 24
    assert gui.attack.MAX_IBM_QUBITS == 29


@pytest.mark.parametrize("size, accepted", [("4", True), ("12", True), ("13", True),
                                            ("16", True), ("17", False), ("3", False)])
def test_generate_keys_accepts_4_to_16_bits(gui, monkeypatch, size, accepted):
    messagebox = MagicMock()
    monkeypatch.setattr(gui.attack, "messagebox", messagebox)
    window = MagicMock()
    window.public_key = None
    window.key_size_var.get.return_value = size

    gui.attack.ShorRSAApp.generate_keys(window)

    if accepted:
        messagebox.showerror.assert_not_called()
        e, n = window.public_key
        d, _ = window.private_key
        assert n.bit_length() == int(size)
        assert pow(pow(2, e, n), d, n) == 2
    else:
        messagebox.showerror.assert_called_once()
        assert window.public_key is None


# --- attacks started from the window

def test_simulated_attack_is_refused_for_a_key_that_is_too_large(gui, no_quantum):
    window = FakeAttackWindow(semiprime(9))
    gui.attack.ShorRSAApp.quantum_attack(window)

    assert no_quantum == []
    assert len(window.results) == 1
    assert "too large for the local simulator" in window.results[0]
    assert "27 qubits" in window.results[0]


def test_simulated_attack_runs_for_an_8_bit_key(gui, no_quantum):
    n = semiprime(8)
    window = FakeAttackWindow(n)
    gui.attack.ShorRSAApp.quantum_attack(window)

    assert no_quantum == [(n, {})]
    assert window.results[0] == "Running Quantum Shor Attack (Simulated)...\n"
    assert window.results[1].startswith("Quantum Shor result:")


@pytest.mark.parametrize("value", [None, "", "   "])
def test_ibm_attack_explains_how_to_set_the_token(gui, no_quantum, monkeypatch, value):
    if value is None:
        monkeypatch.delenv("IBM_QUANTUM_TOKEN", raising=False)
    else:
        monkeypatch.setenv("IBM_QUANTUM_TOKEN", value)
    window = FakeAttackWindow(semiprime(8))

    gui.attack.ShorRSAApp.quantum_attack_ibm(window)

    assert no_quantum == []
    assert window.results == [gui.attack.IBM_CREDENTIALS_HELP]
    assert "IBM_QUANTUM_TOKEN" in window.results[0]
    assert "IBM_QUANTUM_INSTANCE" in window.results[0]


def test_ibm_attack_passes_the_token_from_the_environment(gui, no_quantum, monkeypatch):
    monkeypatch.setenv("IBM_QUANTUM_TOKEN", "  from-environment\n")
    n = semiprime(9)
    window = FakeAttackWindow(n)

    gui.attack.ShorRSAApp.quantum_attack_ibm(window)

    assert no_quantum == [(n, {"use_ibm_hardware": True, "ibm_token": "from-environment"})]
    assert window.results[0] == "Running Quantum Shor Attack (IBM Hardware)...\n"
    assert window.results[1].startswith("IBM Quantum result:")


def test_ibm_attack_is_refused_for_a_key_that_is_too_large(gui, no_quantum, monkeypatch):
    monkeypatch.setenv("IBM_QUANTUM_TOKEN", "from-environment")
    window = FakeAttackWindow(semiprime(10))

    gui.attack.ShorRSAApp.quantum_attack_ibm(window)

    assert no_quantum == []
    assert "too large for the IBM hardware attack" in window.results[0]
    assert "30 qubits" in window.results[0]


@pytest.mark.parametrize("bits", [4, 8, 12, 13, 16])
def test_classical_attack_has_no_size_limit(gui, bits):
    """The classical attack is randomised and may give up, so allow retries."""
    n = semiprime(bits)
    for _ in range(25):
        window = FakeAttackWindow(n)
        with contextlib.redirect_stdout(io.StringIO()):
            gui.attack.ShorRSAApp.classical_attack(window)
        match = re.fullmatch(r"Classical Shor result: (\d+) \* (\d+) = (\d+)\n", window.results[-1])
        if match:
            p, q, product = map(int, match.groups())
            assert p * q == product == n and 1 < p < n
            return
    pytest.fail(f"classical attack did not factor {n} in 25 runs: {window.results}")


# --- the transfer window, driven over a real loopback connection

class FakeVariable:
    def __init__(self, value=None):
        self.value = value

    def get(self):
        return self.value

    def set(self, value):
        self.value = value


def free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


def fake_transfer_window(gui_class, port):
    """An object with the real send/receive methods of the window but no widgets.

    Its server loop accepts exactly one connection.
    """
    class Window:
        send_files = gui_class.send_files
        receive_files = gui_class.receive_files
        create_zip = gui_class.create_zip
        show_progress = gui_class.show_progress

        def __init__(self):
            self.files_to_send = []
            self.host_var = FakeVariable("127.0.0.1")
            self.port_var = FakeVariable(str(port))
            self.progress_var = FakeVariable(0.0)
            self.messages = []
            self.accepts_left = 1

        def log(self, message):
            self.messages.append(message)

        def update_idletasks(self):
            pass

        @property
        def server_running(self):
            self.accepts_left -= 1
            return self.accepts_left >= 0

        @server_running.setter
        def server_running(self, value):
            pass

    return Window()


def start_receiver(gui, monkeypatch, tmp_path):
    """Run receive_files() of a fake window in a thread; return (window, thread, save_dir, popups)."""
    save_dir = tmp_path / "Received Files"
    popups = MagicMock()
    monkeypatch.setattr(gui.transfer, "SAVE_DIR", str(save_dir))
    monkeypatch.setattr(gui.transfer, "messagebox", popups)

    receiver = fake_transfer_window(gui.transfer.FileTransferGUI, free_port())
    thread = threading.Thread(target=receiver.receive_files, daemon=True)
    thread.start()
    deadline = time.monotonic() + 10
    while not receiver.messages and time.monotonic() < deadline:
        time.sleep(0.01)
    assert receiver.messages and receiver.messages[0].startswith("Server listening"), receiver.messages
    return receiver, thread, save_dir, popups


def test_transfer_window_sends_and_receives_files(gui, monkeypatch, tmp_path):
    source_dir = tmp_path / "source"
    source_dir.mkdir()
    files = {"report.txt": b"hybrid post-quantum\n" * 50, "data.bin": os.urandom(200_000)}
    for name, data in files.items():
        (source_dir / name).write_bytes(data)

    receiver, thread, save_dir, popups = start_receiver(gui, monkeypatch, tmp_path)
    sender = fake_transfer_window(gui.transfer.FileTransferGUI, receiver.port_var.get())
    sender.files_to_send = [str(source_dir / name) for name in files]
    sender.send_files()
    thread.join(10)

    assert not thread.is_alive()
    popups.showerror.assert_not_called()
    assert sender.messages[-1] == "Files sent successfully!"
    assert sender.progress_var.get() == 100
    assert any(message.startswith("Progress: 100.00%") for message in sender.messages)
    # the sender removed its temporary archive again
    assert sorted(os.listdir(source_dir)) == sorted(files)

    assert "\nFiles received successfully!" in receiver.messages
    assert receiver.progress_var.get() == 100
    popups.showinfo.assert_called_once()
    # one folder named after the archive, the archive itself removed
    (extract_dir,) = list(save_dir.iterdir())
    assert extract_dir.is_dir() and re.fullmatch(r"transfer_\d{8}_\d{6}", extract_dir.name)
    for name, data in files.items():
        assert (extract_dir / name).read_bytes() == data


@pytest.mark.parametrize("filename, member", [
    ("../../evil.zip", "harmless.txt"),        # hostile archive name in the header
    ("transfer_1.zip", "../../evil.txt"),      # hostile member name inside the archive
])
def test_transfer_window_rejects_hostile_senders(gui, monkeypatch, tmp_path, filename, member):
    crafted = tmp_path / "crafted.zip"
    with zipfile.ZipFile(crafted, 'w') as zipf:
        zipf.writestr(member, b"evil")
    body = crafted.read_bytes()
    os.remove(crafted)
    sandbox = tmp_path / "deep" / "er"
    sandbox.mkdir(parents=True)

    receiver, thread, save_dir, popups = start_receiver(gui, monkeypatch, sandbox)
    header = '{"filename": "%s", "filesize": %d}' % (filename, len(body))
    with socket.create_connection(("127.0.0.1", int(receiver.port_var.get())), timeout=10) as sock:
        sock.sendall(f"{len(header):10d}".encode() + header.encode() + body)
    thread.join(10)

    assert not thread.is_alive()
    assert any(message.startswith("Error receiving files:") for message in receiver.messages)
    assert "\nFiles received successfully!" not in receiver.messages
    popups.showinfo.assert_not_called()
    # nothing was written anywhere below tmp_path
    leftovers = [path for path in tmp_path.rglob("*") if path.is_file()]
    assert leftovers == []
