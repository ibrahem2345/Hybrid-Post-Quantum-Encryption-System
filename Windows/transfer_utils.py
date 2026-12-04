"""Socket protocol helpers for the file-transfer window.

This module has no Tkinter dependency, so the protocol can be used and tested
without a display. Windows/send_recive.py calls these functions and only adds
the logging, the progress bar and the message boxes.

Wire format (one archive per connection):

    10 bytes   length of the JSON header as a decimal number, space padded
    N bytes    JSON header: {"filename": <str>, "filesize": <int>}
    filesize   raw bytes of the ZIP archive

The transfer is plain TCP: these helpers validate what a peer sends, but they
do not authenticate the peer and do not encrypt the stream.
"""
import json
import os
import shutil
import zipfile

from CONFIG import BUFFER_SIZE

HEADER_LENGTH_FIELD = 10            # size of the decimal length field, in bytes
MAX_HEADER_SIZE = 4096              # largest JSON header accepted, in bytes
MAX_FILE_SIZE = 4 * 1024 ** 3       # largest archive accepted (4 GiB)
MAX_EXTRACTED_SIZE = 4 * 1024 ** 3  # largest total uncompressed size (4 GiB)
MAX_FILENAME_LENGTH = 255


class TransferError(Exception):
    """A peer sent data that breaks the protocol or fails validation."""


def recv_exact(conn, n):
    """Read exactly n bytes from conn; raise TransferError if the stream ends first."""
    chunks = []
    remaining = n
    while remaining > 0:
        chunk = conn.recv(min(remaining, BUFFER_SIZE))
        if not chunk:
            raise TransferError(f"Connection closed after {n - remaining} of {n} bytes")
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def safe_filename(name):
    """Return name unchanged if it is a plain file name, else raise TransferError.

    Rejected: non-strings, empty names, "." and "..", anything containing a
    path separator ("/" or "\\"), a drive or stream separator (":") or a
    control character, names that are not valid Unicode text (a lone
    surrogate) and names longer than MAX_FILENAME_LENGTH. Absolute paths are
    covered by the separator and drive checks.
    """
    if not isinstance(name, str) or not name:
        raise TransferError("File name is missing or empty")
    if name in (".", ".."):
        raise TransferError(f"Invalid file name: {name!r}")
    if len(name) > MAX_FILENAME_LENGTH:
        raise TransferError("File name is too long")
    if any(ch in "/\\:" or ord(ch) < 32 for ch in name):
        raise TransferError(f"File name must not contain a path: {name!r}")
    try:
        name.encode("utf-8")
    except UnicodeEncodeError:
        raise TransferError(f"File name is not valid Unicode text: {name!r}") from None
    return name


def send_archive(sock, zip_path, on_progress=None):
    """Send the archive at zip_path over a connected socket.

    on_progress(sent_bytes, total_bytes) is called after every chunk.
    Returns the number of archive bytes sent.
    """
    file_size = os.path.getsize(zip_path)
    header = json.dumps({
        "filename": os.path.basename(zip_path),
        "filesize": file_size
    }).encode()
    sock.sendall(f"{len(header):{HEADER_LENGTH_FIELD}d}".encode())
    sock.sendall(header)

    total_sent = 0
    with open(zip_path, 'rb') as f:
        while True:
            chunk = f.read(BUFFER_SIZE)
            if not chunk:
                break
            sock.sendall(chunk)
            total_sent += len(chunk)
            if on_progress:
                on_progress(total_sent, file_size)
    return total_sent


def read_header(conn, max_size=MAX_FILE_SIZE):
    """Read and validate the header. Returns (filename, filesize)."""
    length_field = recv_exact(conn, HEADER_LENGTH_FIELD)
    try:
        length_text = length_field.decode("ascii").strip()
    except UnicodeDecodeError:
        length_text = ""
    if not length_text.isdigit():
        raise TransferError("Malformed header length field")
    header_len = int(length_text)
    if not 0 < header_len <= MAX_HEADER_SIZE:
        raise TransferError(f"Header length {header_len} is out of range")

    try:
        header = json.loads(recv_exact(conn, header_len).decode("utf-8"))
    except (ValueError, RecursionError):
        raise TransferError("Header is not valid JSON") from None
    if not isinstance(header, dict):
        raise TransferError("Header is not a JSON object")

    filename = safe_filename(header.get("filename"))
    file_size = header.get("filesize")
    if not isinstance(file_size, int) or isinstance(file_size, bool):
        raise TransferError("File size is missing or not an integer")
    if not 0 <= file_size <= max_size:
        raise TransferError(f"File size {file_size} is out of range (limit: {max_size} bytes)")
    return filename, file_size


def receive_archive(conn, save_dir, on_progress=None, max_size=MAX_FILE_SIZE):
    """Receive one archive from conn and store it in save_dir.

    The header is validated before anything is written, the body is written to
    disk chunk by chunk, and an existing file is never overwritten. If the
    stream ends early the partial file is removed and TransferError is raised.
    on_progress(received_bytes, total_bytes) is called after every chunk.
    Returns the path of the saved archive.
    """
    filename, file_size = read_header(conn, max_size)
    return _receive_body(conn, save_dir, filename, file_size, on_progress)


def _receive_body(conn, save_dir, filename, file_size, on_progress=None):
    """Write the file_size bytes that follow the header to the new file save_dir/filename."""
    os.makedirs(save_dir, exist_ok=True)
    zip_path = os.path.join(save_dir, filename)
    try:
        f = open(zip_path, 'xb')
    except FileExistsError:
        raise TransferError(f"A file named {filename!r} already exists in {save_dir!r}") from None

    received = 0
    try:
        with f:
            while received < file_size:
                chunk = conn.recv(min(BUFFER_SIZE, file_size - received))
                if not chunk:
                    raise TransferError(
                        f"Connection closed after {received} of {file_size} bytes")
                f.write(chunk)
                received += len(chunk)
                if on_progress:
                    on_progress(received, file_size)
    except BaseException:
        os.remove(zip_path)
        raise
    return zip_path


def _is_inside(root, path):
    try:
        return os.path.commonpath([root, path]) == root
    except ValueError:  # for example paths on different drives on Windows
        return False


def safe_extract(zip_path, dest_dir, max_total_size=MAX_EXTRACTED_SIZE):
    """Extract zip_path into dest_dir after checking every member.

    The archive is rejected with TransferError, and nothing is extracted, if a
    member would resolve outside dest_dir or if the declared uncompressed size
    of all members exceeds max_total_size. Returns the list of member names.
    """
    dest_root = os.path.realpath(dest_dir)
    try:
        with zipfile.ZipFile(zip_path, 'r') as zipf:
            members = zipf.infolist()
            for member in members:
                target = os.path.realpath(os.path.join(dest_root, member.filename))
                if not _is_inside(dest_root, target):
                    raise TransferError(
                        f"Archive member would be written outside the destination: "
                        f"{member.filename!r}")
            if sum(member.file_size for member in members) > max_total_size:
                raise TransferError("Archive is too large when uncompressed")

            os.makedirs(dest_root, exist_ok=True)
            zipf.extractall(dest_root)
    except zipfile.BadZipFile:
        raise TransferError("Received file is not a valid ZIP archive") from None
    return [member.filename for member in members]


def receive_and_extract(conn, save_dir, on_progress=None, max_size=MAX_FILE_SIZE):
    """Receive one archive and extract it into the new folder
    save_dir/<archive name without extension>/. Returns that folder.

    The transfer is refused, before the archive body is read, if the name has
    no extension or if that folder already exists, so the files of an earlier
    transfer are never overwritten. The temporary archive is deleted whether
    extraction succeeded or not, and after a failure the folder is removed
    again, so a failed transfer leaves nothing behind.
    """
    filename, file_size = read_header(conn, max_size)
    stem, extension = os.path.splitext(filename)
    if not extension:
        raise TransferError("Archive name has no file extension")

    os.makedirs(save_dir, exist_ok=True)
    extract_dir = os.path.join(save_dir, stem)
    try:
        os.mkdir(extract_dir)
    except FileExistsError:
        raise TransferError(f"A folder named {stem!r} already exists in {save_dir!r}") from None

    try:
        zip_path = _receive_body(conn, save_dir, filename, file_size, on_progress)
        try:
            safe_extract(zip_path, extract_dir)
        finally:
            os.remove(zip_path)
    except BaseException:
        shutil.rmtree(extract_dir, ignore_errors=True)
        raise
    return extract_dir
