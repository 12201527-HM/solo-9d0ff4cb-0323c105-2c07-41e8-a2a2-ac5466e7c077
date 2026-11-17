"""Redacted-package generation.

Given an already published (size + SHA-256 verified) diagnostic ZIP, build a
new ZIP containing only the ``.jsonl`` entries, with every JSON value whose
key (at any nesting level) compares case-insensitively to ``token``,
``password`` or ``authorization`` replaced by ``[REDACTED]``.

Security properties enforced here:

* the source is verified against its registered size *and* SHA-256, and the
  same open file descriptor is then read for extraction -- verification and
  reading can never diverge onto two different files;
* duplicate entry names and entries that escape the archive root
  (absolute paths, drive letters, ``..`` traversal) reject the whole job;
* encrypted entries reject the job;
* every non-empty ``.jsonl`` line must parse as JSON, otherwise the job is
  rejected as a bad log;
* the cumulative uncompressed size of collected ``.jsonl`` entries is hard
  capped at :data:`MAX_TOTAL_UNCOMPRESSED` (32 MiB);
* nothing is written to the destination before the whole transform
  succeeds, so a rejected job leaves no downloadable copy behind.
"""
from __future__ import annotations

import hashlib
import io
import json
import os
import re
import zipfile
from dataclasses import dataclass
from pathlib import Path

REDACTION_MARKER = "[REDACTED]"
SENSITIVE_KEYS = frozenset({"token", "password", "authorization"})
MAX_TOTAL_UNCOMPRESSED = 32 * 1024 * 1024  # 32 MiB cumulative cap
READ_BUF = 1024 * 1024


class RedactionError(Exception):
    """A content-level rejection (HTTP 422). No artifact is produced."""

    def __init__(self, reason: str, detail: str | None = None):
        super().__init__(detail or reason)
        self.reason = reason
        self.detail = detail or reason


class SourceVerifyError(Exception):
    """The registered source copy fails size/SHA-256 verification (HTTP 409)."""

    def __init__(self, reason: str, detail: str | None = None):
        super().__init__(detail or reason)
        self.reason = reason
        self.detail = detail or reason


@dataclass
class RedactionResult:
    entries: int          # number of .jsonl entries collected
    log_lines: int        # number of JSONL lines written
    bytes_in: int         # uncompressed bytes read from .jsonl entries
    size: int             # size of the produced ZIP
    sha256: str           # sha256 of the produced ZIP


def redact_value(obj):
    """Recursively replace values of sensitive keys.

    Key matching is case-insensitive and applies at every nesting level
    (dicts inside dicts and inside lists). Non-dict values are returned
    unchanged; list elements are walked.
    """
    if isinstance(obj, dict):
        out = {}
        for key, value in obj.items():
            if isinstance(key, str) and key.lower() in SENSITIVE_KEYS:
                out[key] = REDACTION_MARKER
            else:
                out[key] = redact_value(value)
        return out
    if isinstance(obj, list):
        return [redact_value(item) for item in obj]
    return obj


def _is_safe_arcname(name: str) -> bool:
    """Reject absolute paths, drive letters and traversal that escapes root."""
    if not name or name.endswith("/"):
        return False
    # Windows drive prefix and backslashes are treated as path separators too.
    normalized = name.replace("\\", "/")
    if normalized.startswith("/"):
        return False
    # os.path.splitdrive only recognizes drives on Windows; check explicitly
    # so a hostile archive is rejected on every host.
    if re.match(r"^[A-Za-z]:", normalized):
        return False
    parts = [p for p in normalized.split("/") if p not in ("", ".")]
    if not parts:
        return False
    depth = 0
    for part in parts:
        if part == "..":
            depth -= 1
            if depth < 0:
                return False
        else:
            depth += 1
    return True


def _redact_jsonl(raw: bytes, *, output_budget: int) -> tuple[bytes, int]:
    """Parse and redact one JSONL blob; return (output bytes, line count).

    Empty / whitespace-only lines are skipped. Any other line that is not
    valid JSON raises :class:`RedactionError`. ``output_budget`` bounds the
    redacted bytes still available under the 32 MiB cap.
    """
    out = io.BytesIO()
    lines = 0
    produced = 0
    # splitlines() covers \n, \r\n and \r without leaving blank fragments.
    for line in raw.splitlines():
        if not line.strip():
            continue
        try:
            obj = json.loads(line.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise RedactionError(
                "bad_log",
                f"invalid JSONL line: {exc.msg if isinstance(exc, json.JSONDecodeError) else exc}",
            ) from exc
        encoded = (
            json.dumps(redact_value(obj), ensure_ascii=False, separators=(",", ":"))
            + "\n"
        ).encode("utf-8")
        produced += len(encoded)
        if produced > output_budget:
            raise RedactionError(
                "size_limit",
                "redacted output exceeded the 32 MiB uncompressed budget",
            )
        out.write(encoded)
        lines += 1
    return out.getvalue(), lines


def verify_source(path: Path, expected_size: int, expected_sha256: str):
    """Open *path*, verify size+SHA-256, and return the open binary file.

    The caller MUST read the archive through the returned descriptor and
    close it afterwards: verification and reading therefore target exactly
    the same file object, eliminating TOCTOU races on the path.
    """
    try:
        f = open(path, "rb")
    except OSError as exc:
        raise SourceVerifyError("source_unreadable", str(exc)) from exc
    try:
        st = os.fstat(f.fileno())
        if st.st_size != expected_size:
            raise SourceVerifyError(
                "size_mismatch",
                f"registered size {expected_size} != on-disk size {st.st_size}",
            )
        digest = hashlib.sha256()
        while True:
            buf = f.read(READ_BUF)
            if not buf:
                break
            digest.update(buf)
        if digest.hexdigest() != expected_sha256.lower():
            raise SourceVerifyError("sha256_mismatch", "source digest differs from registration")
        # Re-stat the same descriptor: a rename/replace on the path cannot
        # change the inode this descriptor is bound to.
        st2 = os.fstat(f.fileno())
        if (st2.st_size, st2.st_ino, st2.st_dev) != (st.st_size, st.st_ino, st.st_dev):
            raise SourceVerifyError("source_changed", "source file changed during verification")
        f.seek(0)
        return f
    except Exception:
        f.close()
        raise


def build_redacted_zip(
    source_path: Path,
    expected_size: int,
    expected_sha256: str,
    max_uncompressed: int | None = None,
) -> tuple[bytes, RedactionResult]:
    """Produce the redacted ZIP entirely in memory and return its bytes.

    Nothing touches the final artifact path until the caller persists the
    returned bytes, so every rejection path leaves no downloadable copy.
    """
    if max_uncompressed is None:
        # Read at call time so tests can monkeypatch the module constant.
        max_uncompressed = MAX_TOTAL_UNCOMPRESSED
    src = verify_source(source_path, expected_size, expected_sha256)
    total_in = 0
    total_out = 0
    entries = 0
    log_lines = 0
    try:
        try:
            zf = zipfile.ZipFile(src)
        except zipfile.BadZipFile as exc:
            raise RedactionError("bad_zip", f"source is not a valid ZIP: {exc}") from exc
        with zf:
            seen: set[str] = set()
            out_buf = io.BytesIO()
            with zipfile.ZipFile(out_buf, "w", zipfile.ZIP_DEFLATED) as out_zip:
                for info in zf.infolist():
                    name = info.filename
                    if info.is_dir():
                        # Directory entries never carry logs; duplicates are
                        # still rejected so the archive namespace is unique.
                        if name in seen:
                            raise RedactionError("duplicate_entry", f"duplicate entry: {name!r}")
                        seen.add(name)
                        continue
                    if not _is_safe_arcname(name):
                        raise RedactionError("unsafe_path", f"unsafe or out-of-root entry: {name!r}")
                    if name in seen:
                        raise RedactionError("duplicate_entry", f"duplicate entry: {name!r}")
                    seen.add(name)

                    # Encrypted entries are unreadable without a password and
                    # must never be silently skipped.
                    if info.flag_bits & 0x1:
                        raise RedactionError("encrypted_entry", f"encrypted entry not supported: {name!r}")
                    if info.compress_type not in (
                        zipfile.ZIP_STORED,
                        zipfile.ZIP_DEFLATED,
                        zipfile.ZIP_BZIP2,
                        zipfile.ZIP_LZMA,
                    ):
                        raise RedactionError(
                            "unsupported_compression",
                            f"unsupported compression for entry: {name!r}",
                        )

                    if not name.lower().endswith(".jsonl"):
                        continue  # other attachments never enter the new package

                    # Budget check before reading so a declared-huge entry is
                    # rejected without decompressing it.
                    if total_in + _declared_size(info) > max_uncompressed:
                        raise RedactionError(
                            "size_limit",
                            "cumulative uncompressed .jsonl size exceeds 32 MiB",
                        )
                    try:
                        with zf.open(info, "r") as member:
                            raw = _read_capped(member, max_uncompressed - total_in, name)
                    except RuntimeError as exc:
                        # zipfile raises RuntimeError for password problems /
                        # bad CRC while reading.
                        raise RedactionError("bad_zip", f"unreadable entry {name!r}: {exc}") from exc
                    except zipfile.BadZipFile as exc:
                        raise RedactionError("bad_zip", f"corrupt entry {name!r}: {exc}") from exc

                    total_in += len(raw)
                    redacted, line_count = _redact_jsonl(
                        raw, output_budget=max_uncompressed - total_out
                    )
                    total_out += len(redacted)
                    out_zip.writestr(name, redacted)
                    entries += 1
                    log_lines += line_count
    finally:
        src.close()

    data = out_buf.getvalue()
    result = RedactionResult(
        entries=entries,
        log_lines=log_lines,
        bytes_in=total_in,
        size=len(data),
        sha256=hashlib.sha256(data).hexdigest(),
    )
    return data, result

def _declared_size(info: zipfile.ZipInfo) -> int:
    # data descriptor / streaming entries may report 0; treat 0 as unknown.
    return max(info.file_size, 0)


def _read_capped(member, budget: int, name: str) -> bytes:
    """Read at most *budget* uncompressed bytes; raise past the 32 MiB cap."""
    chunks: list[bytes] = []
    total = 0
    while True:
        buf = member.read(READ_BUF)
        if not buf:
            break
        total += len(buf)
        if total > budget:
            raise RedactionError(
                "size_limit",
                f"cumulative uncompressed .jsonl size exceeds 32 MiB at {name!r}",
            )
        chunks.append(buf)
    return b"".join(chunks)
