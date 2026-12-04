"""Tests for the file-transfer protocol helpers in Windows/transfer_utils.py.

The helpers have no Tkinter dependency, so these tests run without a display.
Everything is written below pytest's tmp_path.
"""
import json
import os
import socket
import threading
import zipfile

import pytest

from CONFIG import BUFFER_SIZE
from Windows import transfer_utils
from Windows.transfer_utils import (
    TransferError,
    read_header,
    receive_and_extract,
    receive_archive,
    recv_exact,
    safe_extract,
    safe_filename,
    send_archive,
)

TIMEOUT = 10  # seconds; keeps a broken test from hanging the suite


# ---------------------------------------------------------------- helpers

def make_zip(path, members):
    """Create a ZIP at path from a {member name: bytes} mapping."""
    with zipfile.ZipFile(path, 'w', zipfile.ZIP_DEFLATED) as zipf:
        for name, data in members.items():
            zipf.writestr(name, data)
    return path


def legacy_header(filename, filesize):
    """Header bytes exactly as the original sender in send_recive.py built them."""
    metadata_json = json.dumps({"filename": filename, "filesize": filesize})
    return f"{len(metadata_json):10d}".encode() + metadata_json.encode()


def raw_header(header_obj):
    """Length field plus an arbitrary JSON value, for malformed-header tests."""
    body = json.dumps(header_obj).encode()
    return f"{len(body):10d}".encode() + body


def peer_sending(data):
    """Return a connected socket whose peer sends data and then closes."""
    ours, theirs = socket.socketpair()
    ours.settimeout(TIMEOUT)

    def feed():
        with theirs:
            theirs.sendall(data)

    threading.Thread(target=feed, daemon=True).start()
    return ours


class DribbleConn:
    """Fake connection that returns at most `step` bytes per recv call."""

    def __init__(self, data, step=1):
        self.data = data
        self.step = step
        self.pos = 0

    def recv(self, n):
        chunk = self.data[self.pos:self.pos + min(n, self.step)]
        self.pos += len(chunk)
        return chunk


def tree(root):
    """All paths below root, relative to it."""
    return sorted(str(p.relative_to(root)) for p in root.rglob("*"))


def serve_once(handler):
    """Accept one connection on 127.0.0.1 and run handler(conn) in a thread.

    Returns (port, thread, outcome); outcome gets "value" or "error".
    """
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.bind(("127.0.0.1", 0))
    server.listen(1)
    server.settimeout(TIMEOUT)
    outcome = {}

    def run():
        try:
            conn, _ = server.accept()
            with conn:
                conn.settimeout(TIMEOUT)
                outcome["value"] = handler(conn)
        except Exception as ex:
            outcome["error"] = ex
        finally:
            server.close()

    thread = threading.Thread(target=run, daemon=True)
    thread.start()
    return server.getsockname()[1], thread, outcome


def connect(port):
    return socket.create_connection(("127.0.0.1", port), timeout=TIMEOUT)


@pytest.fixture
def sandbox(tmp_path):
    """A save directory two levels below tmp_path, so "../../x" stays in tmp_path."""
    save_dir = tmp_path / "home" / "Received Files"
    save_dir.parent.mkdir()
    return save_dir


# ---------------------------------------------------------------- recv_exact

def test_recv_exact_reassembles_fragmented_data():
    conn = DribbleConn(b"0123456789abcdef", step=3)
    assert recv_exact(conn, 10) == b"0123456789"
    assert recv_exact(conn, 6) == b"abcdef"


def test_recv_exact_does_not_read_past_the_requested_length():
    conn = DribbleConn(b"0123456789abcdef", step=100)
    assert recv_exact(conn, 4) == b"0123"
    assert conn.pos == 4


def test_recv_exact_zero_bytes():
    assert recv_exact(DribbleConn(b""), 0) == b""


def test_recv_exact_raises_when_stream_ends_early():
    with peer_sending(b"only 13 bytes") as conn:
        with pytest.raises(TransferError, match="13 of 20"):
            recv_exact(conn, 20)


# ---------------------------------------------------------------- safe_filename

@pytest.mark.parametrize("name", [
    "transfer_20260101_120000.zip",
    "report.final.zip",
    "archive with spaces.zip",
    "..hidden.zip",
])
def test_safe_filename_accepts_plain_names(name):
    assert safe_filename(name) == name


@pytest.mark.parametrize("name", [
    "",
    ".",
    "..",
    "../../evil.zip",
    "/etc/evil.zip",
    "sub/evil.zip",
    "..\\..\\evil.zip",
    "C:\\Users\\evil.zip",
    "C:evil.zip",
    "\\\\server\\share\\evil.zip",
    "evil\x00.zip",
    "evil\n.zip",
    "\ud800.zip",            # lone surrogate: cannot be encoded as a file name
    "evil\udcff.zip",
    "a" * 256,
    None,
    123,
    b"evil.zip",
    ["evil.zip"],
])
def test_safe_filename_rejects_paths_and_non_names(name):
    with pytest.raises(TransferError):
        safe_filename(name)


# ---------------------------------------------------------------- wire format

def test_send_archive_keeps_the_original_wire_format(tmp_path):
    zip_path = make_zip(tmp_path / "transfer_20260101_120000.zip", {"a.txt": b"hello"})
    zip_bytes = zip_path.read_bytes()

    ours, theirs = socket.socketpair()
    with ours, theirs:
        theirs.settimeout(TIMEOUT)
        progress = []
        sent = send_archive(ours, str(zip_path), on_progress=lambda d, t: progress.append((d, t)))
        ours.shutdown(socket.SHUT_WR)
        received = b""
        while True:
            chunk = theirs.recv(BUFFER_SIZE)
            if not chunk:
                break
            received += chunk

    header = legacy_header("transfer_20260101_120000.zip", len(zip_bytes))
    assert received == header + zip_bytes
    assert received[:10].decode().strip() == str(len(header) - 10)
    assert sent == len(zip_bytes)
    assert progress[-1] == (len(zip_bytes), len(zip_bytes))


def test_read_header_parses_the_original_header():
    conn = DribbleConn(legacy_header("transfer_1.zip", 1234) + b"BODY", step=1)
    assert read_header(conn) == ("transfer_1.zip", 1234)
    # nothing of the body was consumed
    assert conn.data[conn.pos:] == b"BODY"


# ---------------------------------------------------------------- round trips

def test_loopback_round_trip(tmp_path):
    members = {
        "notes.txt": b"post-quantum\n" * 100,
        "random.bin": os.urandom(5 * BUFFER_SIZE + 123),  # incompressible: several chunks
    }
    (tmp_path / "out").mkdir()
    zip_path = make_zip(tmp_path / "out" / "transfer_20260101_120000.zip", members)
    save_dir = tmp_path / "Received Files"
    recv_progress, send_progress = [], []

    port, thread, outcome = serve_once(
        lambda conn: receive_archive(conn, str(save_dir),
                                     on_progress=lambda d, t: recv_progress.append((d, t))))
    with connect(port) as sock:
        send_archive(sock, str(zip_path), on_progress=lambda d, t: send_progress.append((d, t)))
    thread.join(TIMEOUT)

    assert not thread.is_alive()
    assert "error" not in outcome, outcome
    saved = outcome["value"]
    assert saved == os.path.join(str(save_dir), "transfer_20260101_120000.zip")
    size = zip_path.stat().st_size
    assert size > 5 * BUFFER_SIZE
    with open(saved, 'rb') as f:
        assert f.read() == zip_path.read_bytes()

    # progress is monotonic and ends at 100 %
    for progress in (recv_progress, send_progress):
        done = [d for d, _ in progress]
        assert done == sorted(done) and len(done) > 1
        assert progress[-1] == (size, size)
        assert all(total == size for _, total in progress)

    extract_dir = tmp_path / "extracted"
    assert sorted(safe_extract(saved, str(extract_dir))) == sorted(members)
    for name, data in members.items():
        assert (extract_dir / name).read_bytes() == data


def test_receive_and_extract_round_trip(tmp_path):
    members = {"one.txt": b"1", "two.bin": os.urandom(BUFFER_SIZE + 1)}
    zip_path = make_zip(tmp_path / "transfer_20260101_120000.zip", members)
    save_dir = tmp_path / "Received Files"

    port, thread, outcome = serve_once(lambda conn: receive_and_extract(conn, str(save_dir)))
    with connect(port) as sock:
        send_archive(sock, str(zip_path))
    thread.join(TIMEOUT)

    assert "error" not in outcome, outcome
    extract_dir = save_dir / "transfer_20260101_120000"
    assert outcome["value"] == str(extract_dir)
    # the temporary archive is gone, only the extracted folder remains
    assert tree(save_dir) == ["transfer_20260101_120000",
                              os.path.join("transfer_20260101_120000", "one.txt"),
                              os.path.join("transfer_20260101_120000", "two.bin")]
    for name, data in members.items():
        assert (extract_dir / name).read_bytes() == data


def test_receiver_accepts_the_original_sender(tmp_path):
    """Replays the send loop of the original send_files() against the new receiver."""
    members = {"doc.txt": b"x" * 1000, "blob.bin": os.urandom(3 * BUFFER_SIZE)}
    zip_path = make_zip(tmp_path / "transfer_20251231_235959.zip", members)
    save_dir = tmp_path / "Received Files"

    port, thread, outcome = serve_once(lambda conn: receive_and_extract(conn, str(save_dir)))
    with connect(port) as s:
        metadata = {
            "filename": os.path.basename(zip_path),
            "filesize": os.path.getsize(zip_path)
        }
        metadata_json = json.dumps(metadata)
        s.send(f"{len(metadata_json):10d}".encode())
        s.send(metadata_json.encode())
        data = zip_path.read_bytes()
        total_sent = 0
        while total_sent < len(data):
            total_sent += s.send(data[total_sent:total_sent + BUFFER_SIZE])
    thread.join(TIMEOUT)

    assert "error" not in outcome, outcome
    for name, content in members.items():
        assert (save_dir / "transfer_20251231_235959" / name).read_bytes() == content


def test_receive_archive_copes_with_one_byte_reads(tmp_path):
    body = make_zip(tmp_path / "src.zip", {"a.txt": b"abc"}).read_bytes()
    conn = DribbleConn(legacy_header("t.zip", len(body)) + body + b"TRAILING", step=1)

    saved = receive_archive(conn, str(tmp_path / "in"))

    with open(saved, 'rb') as f:
        assert f.read() == body
    # exactly header + body were consumed, nothing more
    assert conn.data[conn.pos:] == b"TRAILING"


def test_empty_archive_body_is_received_without_progress_calls(tmp_path):
    calls = []
    saved = receive_archive(DribbleConn(legacy_header("empty.zip", 0), step=64),
                            str(tmp_path / "in"), on_progress=lambda d, t: calls.append((d, t)))
    assert os.path.getsize(saved) == 0
    assert calls == []


# ---------------------------------------------------------------- hostile headers

@pytest.mark.parametrize("make_name", [
    lambda tmp: "../../evil.zip",
    lambda tmp: "../evil.zip",
    lambda tmp: "..\\..\\evil.zip",
    lambda tmp: str(tmp / "outside" / "evil.zip"),   # absolute path
    lambda tmp: "C:\\evil.zip",
    lambda tmp: "..",
    lambda tmp: ".",
    lambda tmp: "",
    lambda tmp: None,
], ids=["dotdot2", "dotdot1", "backslashes", "absolute", "drive", "parent", "curdir", "empty", "null"])
def test_malicious_file_name_is_rejected_and_nothing_is_written(tmp_path, sandbox, make_name):
    (tmp_path / "outside").mkdir()
    before = tree(tmp_path)
    body = b"PK-not-really-a-zip"
    name = make_name(tmp_path)

    with peer_sending(raw_header({"filename": name, "filesize": len(body)}) + body) as conn:
        with pytest.raises(TransferError):
            receive_and_extract(conn, str(sandbox))

    # no file anywhere, and the save directory was not even created
    assert tree(tmp_path) == before
    assert not sandbox.exists()


def test_malicious_file_name_over_a_real_socket(tmp_path, sandbox):
    body = make_zip(tmp_path / "src.zip", {"a.txt": b"abc"}).read_bytes()
    os.remove(tmp_path / "src.zip")
    before = tree(tmp_path)

    port, thread, outcome = serve_once(lambda conn: receive_and_extract(conn, str(sandbox)))
    with connect(port) as sock:
        sock.sendall(legacy_header("../../evil.zip", len(body)) + body)
    thread.join(TIMEOUT)

    assert isinstance(outcome.get("error"), TransferError)
    assert tree(tmp_path) == before
    assert not (tmp_path / "evil.zip").exists()


def test_file_name_with_a_lone_surrogate_is_rejected_as_a_transfer_error(tmp_path, sandbox):
    """JSON can carry a lone surrogate as an escape; it must not surface as a codec error."""
    before = tree(tmp_path)
    header = b'{"filename": "\\ud800.zip", "filesize": 3}'
    assert json.loads(header)["filename"] == "\ud800.zip"

    with peer_sending(f"{len(header):10d}".encode() + header + b"abc") as conn:
        with pytest.raises(TransferError, match="not valid Unicode"):
            receive_and_extract(conn, str(sandbox))

    assert tree(tmp_path) == before
    assert not sandbox.exists()


@pytest.mark.parametrize("filesize", [
    -1,
    transfer_utils.MAX_FILE_SIZE + 1,
    10 ** 30,
    "12",
    1.5,
    None,
    True,
    [12],
])
def test_invalid_file_size_is_rejected(tmp_path, filesize):
    save_dir = tmp_path / "Received Files"
    with peer_sending(raw_header({"filename": "t.zip", "filesize": filesize}) + b"x" * 12) as conn:
        with pytest.raises(TransferError, match="[Ff]ile size"):
            receive_archive(conn, str(save_dir))
    assert not save_dir.exists()


def test_file_size_limit_is_configurable(tmp_path):
    save_dir = tmp_path / "Received Files"
    with peer_sending(legacy_header("t.zip", 101) + b"x" * 101) as conn:
        with pytest.raises(TransferError, match="out of range"):
            receive_archive(conn, str(save_dir), max_size=100)
    assert not save_dir.exists()

    with peer_sending(legacy_header("t.zip", 100) + b"x" * 100) as conn:
        saved = receive_archive(conn, str(save_dir), max_size=100)
    assert os.path.getsize(saved) == 100


@pytest.mark.parametrize("prefix", [
    b"abcdefghij",                    # not a number
    b"        -5",                    # negative length
    b"         0",                    # empty header
    b"9999999999",                    # far larger than MAX_HEADER_SIZE
    b"      1e2 ",                    # not a plain decimal
    b"\xff\xfe\xfd\xfc\xfb\xfa\xf9\xf8\xf7\xf6",
])
def test_malformed_length_field_is_rejected(tmp_path, prefix):
    save_dir = tmp_path / "Received Files"
    with peer_sending(prefix + b'{"filename": "t.zip", "filesize": 1}x') as conn:
        with pytest.raises(TransferError, match="[Hh]eader length"):
            receive_archive(conn, str(save_dir))
    assert not save_dir.exists()


@pytest.mark.parametrize("body", [
    b"this is not json",
    b"[1, 2, 3]",
    b'"just a string"',
    b"\xff\xfe\x00\x01",
    b"[" * 3000,
])
def test_malformed_json_header_is_rejected(tmp_path, body):
    save_dir = tmp_path / "Received Files"
    with peer_sending(f"{len(body):10d}".encode() + body) as conn:
        with pytest.raises(TransferError, match="Header is not"):
            receive_archive(conn, str(save_dir))
    assert not save_dir.exists()


# ---------------------------------------------------------------- truncated streams

def test_truncated_body_raises_and_leaves_no_partial_file(tmp_path):
    save_dir = tmp_path / "Received Files"
    with peer_sending(legacy_header("t.zip", 1000) + b"x" * 400) as conn:
        with pytest.raises(TransferError, match="400 of 1000"):
            receive_archive(conn, str(save_dir))
    assert tree(save_dir) == []


def test_truncated_body_over_a_real_socket(tmp_path):
    save_dir = tmp_path / "Received Files"
    size = 4 * BUFFER_SIZE

    port, thread, outcome = serve_once(lambda conn: receive_and_extract(conn, str(save_dir)))
    with connect(port) as sock:
        sock.sendall(legacy_header("t.zip", size) + os.urandom(size // 2))
    thread.join(TIMEOUT)

    assert isinstance(outcome.get("error"), TransferError)
    assert tree(save_dir) == []


@pytest.mark.parametrize("data", [
    b"",                                             # nothing at all
    b"     ",                                        # half a length field
    b"        50" + b'{"filename": "t.zip"',         # header cut short
])
def test_truncated_header_raises(tmp_path, data):
    save_dir = tmp_path / "Received Files"
    with peer_sending(data) as conn:
        with pytest.raises(TransferError, match="Connection closed"):
            receive_archive(conn, str(save_dir))
    assert not save_dir.exists()


def test_existing_file_is_not_overwritten(tmp_path):
    save_dir = tmp_path / "Received Files"
    save_dir.mkdir()
    (save_dir / "t.zip").write_bytes(b"keep me")

    with peer_sending(legacy_header("t.zip", 3) + b"new") as conn:
        with pytest.raises(TransferError, match="already exists"):
            receive_archive(conn, str(save_dir))

    assert (save_dir / "t.zip").read_bytes() == b"keep me"


# ---------------------------------------------------------------- safe_extract

def test_safe_extract_extracts_a_normal_archive(tmp_path):
    members = {"a.txt": b"A", "sub/dir/b.txt": b"B"}
    zip_path = make_zip(tmp_path / "ok.zip", members)
    dest = tmp_path / "dest"

    assert safe_extract(str(zip_path), str(dest)) == list(members)
    assert (dest / "a.txt").read_bytes() == b"A"
    assert (dest / "sub" / "dir" / "b.txt").read_bytes() == b"B"


@pytest.mark.parametrize("make_member", [
    lambda tmp: "../evil.txt",
    lambda tmp: "../../evil.txt",
    lambda tmp: "sub/../../evil.txt",
    lambda tmp: (tmp / "outside" / "evil.txt").as_posix(),   # absolute path
], ids=["dotdot1", "dotdot2", "nested-dotdot", "absolute"])
def test_safe_extract_rejects_members_outside_the_destination(tmp_path, make_member):
    (tmp_path / "outside").mkdir()
    member = make_member(tmp_path)
    zip_path = make_zip(tmp_path / "crafted.zip", {"good.txt": b"ok", member: b"evil"})
    with zipfile.ZipFile(zip_path) as zipf:
        assert member in zipf.namelist()      # the archive really carries the crafted name
    dest = tmp_path / "home" / "dest"
    dest.parent.mkdir()
    before = tree(tmp_path)

    with pytest.raises(TransferError, match="outside the destination"):
        safe_extract(str(zip_path), str(dest))

    # nothing was extracted at all: not outside, and not the harmless member either
    assert tree(tmp_path) == before
    assert not dest.exists()


def test_safe_extract_rejects_members_that_escape_through_a_symlink(tmp_path):
    outside = tmp_path / "outside"
    outside.mkdir()
    dest = tmp_path / "dest"
    dest.mkdir()
    try:
        os.symlink(outside, dest / "link", target_is_directory=True)
    except (OSError, NotImplementedError):
        pytest.skip("symbolic links are not available")
    zip_path = make_zip(tmp_path / "crafted.zip", {"link/evil.txt": b"evil"})

    with pytest.raises(TransferError, match="outside the destination"):
        safe_extract(str(zip_path), str(dest))
    assert tree(outside) == []


def test_safe_extract_enforces_the_uncompressed_size_limit(tmp_path):
    zip_path = make_zip(tmp_path / "bomb.zip", {"zeros.bin": b"\0" * 100_000})
    assert zip_path.stat().st_size < 1000          # compresses to almost nothing
    dest = tmp_path / "dest"

    with pytest.raises(TransferError, match="too large"):
        safe_extract(str(zip_path), str(dest), max_total_size=50_000)
    assert not dest.exists()

    safe_extract(str(zip_path), str(dest), max_total_size=100_000)
    assert (dest / "zeros.bin").stat().st_size == 100_000


def test_safe_extract_rejects_a_file_that_is_not_a_zip(tmp_path):
    not_zip = tmp_path / "fake.zip"
    not_zip.write_bytes(b"this is not a zip archive")
    with pytest.raises(TransferError, match="not a valid ZIP"):
        safe_extract(str(not_zip), str(tmp_path / "dest"))
    assert not (tmp_path / "dest").exists()


# ---------------------------------------------------------------- receive_and_extract

def test_crafted_zip_sent_over_a_real_socket_stays_inside(tmp_path, sandbox):
    crafted = make_zip(tmp_path / "transfer_1.zip", {"../../evil.txt": b"evil", "ok.txt": b"ok"})
    body = crafted.read_bytes()
    os.remove(crafted)
    before = tree(tmp_path)

    port, thread, outcome = serve_once(lambda conn: receive_and_extract(conn, str(sandbox)))
    with connect(port) as sock:
        sock.sendall(legacy_header("transfer_1.zip", len(body)) + body)
    thread.join(TIMEOUT)

    assert isinstance(outcome.get("error"), TransferError)
    # the temporary archive was removed and nothing was extracted anywhere
    assert tree(sandbox) == []
    assert [p for p in tree(tmp_path) if p not in before] == [os.path.join("home", "Received Files")]


def test_receive_and_extract_removes_the_archive_when_extraction_fails(tmp_path):
    save_dir = tmp_path / "Received Files"
    with peer_sending(legacy_header("broken.zip", 9) + b"not a zip") as conn:
        with pytest.raises(TransferError, match="not a valid ZIP"):
            receive_and_extract(conn, str(save_dir))
    assert tree(save_dir) == []


def test_receive_and_extract_requires_a_file_extension(tmp_path):
    body = make_zip(tmp_path / "src.zip", {"a.txt": b"abc"}).read_bytes()
    save_dir = tmp_path / "Received Files"
    with peer_sending(legacy_header("noextension", len(body)) + body) as conn:
        with pytest.raises(TransferError, match="no file extension"):
            receive_and_extract(conn, str(save_dir))
    assert not save_dir.exists()


@pytest.mark.parametrize("second_name", ["transfer_1.zip", "transfer_1.bin"],
                         ids=["same-name", "same-folder"])
def test_second_transfer_into_an_existing_folder_is_refused(tmp_path, second_name):
    """Files extracted by an earlier transfer are not overwritten by a later one."""
    first = make_zip(tmp_path / "first.zip", {"report.pdf.enc": b"ORIGINAL"}).read_bytes()
    second = make_zip(tmp_path / "second.zip", {"report.pdf.enc": b"REPLACED",
                                                "extra.txt": b"new"}).read_bytes()
    save_dir = tmp_path / "Received Files"

    with peer_sending(legacy_header("transfer_1.zip", len(first)) + first) as conn:
        extract_dir = receive_and_extract(conn, str(save_dir))
    assert extract_dir == str(save_dir / "transfer_1")

    conn = DribbleConn(legacy_header(second_name, len(second)) + second, step=64)
    with pytest.raises(TransferError, match="already exists"):
        receive_and_extract(conn, str(save_dir))

    # refused after the header: no byte of the archive body was read
    assert conn.data[conn.pos:] == second
    assert tree(save_dir) == ["transfer_1", os.path.join("transfer_1", "report.pdf.enc")]
    assert (save_dir / "transfer_1" / "report.pdf.enc").read_bytes() == b"ORIGINAL"


def test_failed_extraction_leaves_no_folder_behind(tmp_path):
    """An archive that breaks during extraction is discarded as a whole."""
    source = tmp_path / "src.zip"
    with zipfile.ZipFile(source, 'w', zipfile.ZIP_STORED) as zipf:
        zipf.writestr("good.txt", b"extracted first")
        zipf.writestr("damaged.bin", b"PAYLOAD-" * 64)
    body = bytearray(source.read_bytes())
    body[body.index(b"PAYLOAD-")] ^= 0xFF           # the member no longer matches its CRC-32
    save_dir = tmp_path / "Received Files"

    with peer_sending(legacy_header("transfer_1.zip", len(body)) + bytes(body)) as conn:
        with pytest.raises(TransferError, match="not a valid ZIP"):
            receive_and_extract(conn, str(save_dir))
    assert tree(save_dir) == []

    # the name is free again for an intact archive
    intact = source.read_bytes()
    with peer_sending(legacy_header("transfer_1.zip", len(intact)) + intact) as conn:
        receive_and_extract(conn, str(save_dir))
    assert (save_dir / "transfer_1" / "damaged.bin").read_bytes() == b"PAYLOAD-" * 64
