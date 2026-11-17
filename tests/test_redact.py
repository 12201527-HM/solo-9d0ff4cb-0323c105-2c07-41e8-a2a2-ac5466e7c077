"""Tests for redacted-package generation.

Covers: happy-path redaction semantics (nested keys, case-insensitivity),
non-.jsonl exclusion, source size/sha verification on the same file,
duplicate / traversal / absolute-path entries, encrypted entries, bad
JSONL, the 32 MiB cumulative cap, disk-failure recovery, idempotent and
concurrent generation (one artifact only), restart recovery, and that the
original package download is never affected.
"""
import hashlib
import io
import json
import random
import sys
import threading
import zipfile
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app import redact as redact_mod  # noqa: E402
from app import storage as storage_mod  # noqa: E402
from app.main import CHUNK_SIZE, create_app  # noqa: E402


def sha256(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def make_zip(entries: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for name, data in entries.items():
            z.writestr(name, data)
    return buf.getvalue()


def make_client(tmp_path: Path) -> TestClient:
    return TestClient(create_app(tmp_path / "data"))


def publish_package(client: TestClient, data: bytes, filename="diag.zip") -> str:
    r = client.post(
        "/api/tasks",
        json={"filename": filename, "size": len(data), "sha256": sha256(data)},
    )
    assert r.status_code == 201, r.text
    tid = r.json()["task_id"]
    for i in range(0, len(data), CHUNK_SIZE):
        rr = client.put(f"/api/tasks/{tid}/chunks/{i // CHUNK_SIZE}",
                        content=data[i:i + CHUNK_SIZE])
        assert rr.status_code == 200, rr.text
    fr = client.post(f"/api/tasks/{tid}/finalize")
    assert fr.status_code == 200, fr.text
    return tid


# --------------------------------------------------------------------- unit

def test_redact_value_nested_and_case_insensitive():
    obj = {
        "Token": "aaa",
        "nested": {"PASSWORD": 123, "keep": {"Authorization": "Bearer x"}},
        "list": [{"token": "t"}, {"ok": 1}],
        "tokenize": "kept",  # exact key match only
    }
    out = redact_mod.redact_value(obj)
    assert out["Token"] == "[REDACTED]"
    assert out["nested"]["PASSWORD"] == "[REDACTED]"
    assert out["nested"]["keep"]["Authorization"] == "[REDACTED]"
    assert out["list"][0]["token"] == "[REDACTED]"
    assert out["list"][1] == {"ok": 1}
    assert out["tokenize"] == "kept"


def test_safe_arcname_guard():
    safe = redact_mod._is_safe_arcname
    assert safe("a/b.jsonl")
    assert safe("a/../b.jsonl")
    assert not safe("../escape.jsonl")
    assert not safe("a/../../escape.jsonl")
    assert not safe("/etc/passwd.jsonl")
    assert not safe("C:\\windows\\x.jsonl")
    assert not safe("dir/")


# ---------------------------------------------------------------- happy path

def test_redaction_happy_path(tmp_path):
    log1 = "\n".join([
        json.dumps({"id": 1, "token": "secret", "msg": "hi"}),
        json.dumps({"id": 2, "nested": {"Password": "p", "auth": "ok"}}),
    ]).encode()
    log2 = json.dumps({"AUTHORIZATION": "Bearer abc", "k": [1, 2]}).encode()
    blob = make_zip({
        "logs/a.jsonl": log1,
        "logs/b.jsonl": log2,
        "notes/readme.txt": b"attachment must be excluded",
        "dump.bin": b"\x00\x01\x02",
        "empty/": b"",
    })
    c = make_client(tmp_path)
    tid = publish_package(c, blob)

    r = c.post(f"/api/tasks/{tid}/redact")
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["state"] == "ready"
    assert body["entries"] == 2
    assert body["log_lines"] == 3

    dl = c.get(f"/api/tasks/{tid}/redacted/download")
    assert dl.status_code == 200
    assert "diag-redacted.zip" in dl.headers["content-disposition"]
    out_zip = zipfile.ZipFile(io.BytesIO(dl.content))
    assert sorted(out_zip.namelist()) == ["logs/a.jsonl", "logs/b.jsonl"]
    lines_a = [json.loads(x) for x in out_zip.read("logs/a.jsonl").splitlines()]
    assert lines_a[0] == {"id": 1, "token": "[REDACTED]", "msg": "hi"}
    assert lines_a[1] == {"id": 2, "nested": {"Password": "[REDACTED]", "auth": "ok"}}
    lines_b = [json.loads(x) for x in out_zip.read("logs/b.jsonl").splitlines()]
    assert lines_b[0] == {"AUTHORIZATION": "[REDACTED]", "k": [1, 2]}
    # recorded size/sha match the served bytes
    assert body["result_size"] == len(dl.content)
    assert body["result_sha256"] == sha256(dl.content)


def test_redaction_requires_published_task(tmp_path):
    c = make_client(tmp_path)
    blob = make_zip({"a.jsonl": b"{}\n"})
    r = c.post("/api/tasks", json={
        "filename": "d.zip", "size": len(blob), "sha256": sha256(blob)})
    tid = r.json()["task_id"]
    assert c.post(f"/api/tasks/{tid}/redact").status_code == 409
    assert c.get(f"/api/tasks/{tid}/redact").status_code == 404
    assert c.get(f"/api/tasks/{tid}/redacted/download").status_code == 404


def test_original_download_unaffected(tmp_path):
    blob = make_zip({"a.jsonl": json.dumps({"token": "x"}).encode() + b"\n",
                     "secret.bin": b"raw attachment"})
    c = make_client(tmp_path)
    tid = publish_package(c, blob)
    c.post(f"/api/tasks/{tid}/redact")
    dl = c.get(f"/api/tasks/{tid}/download")
    assert dl.status_code == 200 and dl.content == blob
    # redacted copy is a distinct file on disk
    data_dir = tmp_path / "data"
    assert (data_dir / "published" / tid).read_bytes() == blob
    red = data_dir / "redacted" / tid
    assert red.exists() and red.read_bytes() != blob
    with zipfile.ZipFile(red) as z:
        assert z.namelist() == ["a.jsonl"]


# ------------------------------------------------------------- rejection set

def _redact_zip(client, blob):
    tid = publish_package(client, blob)
    r = client.post(f"/api/tasks/{tid}/redact")
    return tid, r


def test_duplicate_entry_rejected_no_copy(tmp_path):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("a.jsonl", b"{}\n")
        z.writestr("a.jsonl", b"{}\n")  # duplicate name
    c = make_client(tmp_path)
    tid, r = _redact_zip(c, buf.getvalue())
    assert r.status_code == 422 and r.json()["error_reason"] == "duplicate_entry"
    assert not (tmp_path / "data" / "redacted").exists() or not list(
        (tmp_path / "data" / "redacted").iterdir())
    assert c.get(f"/api/tasks/{tid}/redacted/download").status_code == 409
    st = c.get(f"/api/tasks/{tid}/redact").json()
    assert st["state"] == "failed"


def test_path_traversal_rejected(tmp_path):
    for evil in ("../escape.jsonl", "a/../../x.jsonl", "/abs/x.jsonl", "C:\\x.jsonl"):
        c = make_client(tmp_path / evil.replace("/", "_").replace(":", ""))
        blob = make_zip({evil: b"{}\n"})
        _, r = _redact_zip(c, blob)
        assert r.status_code == 422 and r.json()["error_reason"] == "unsafe_path", evil


def test_encrypted_entry_rejected(tmp_path):
    # Build a ZIP then flip the encryption bit (general purpose flag bit 0)
    # in both the local header and the central-directory header.
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("plain.jsonl", b"{}\n")
        z.writestr("secret.jsonl", b"{}\n")
    raw = bytearray(buf.getvalue())
    target = b"secret.jsonl"
    pos = raw.find(target)
    flipped = 0
    while pos != -1:
        # A name occurrence belongs either to a 30-byte local header
        # (sig PK\x03\x04) or a 46-byte central-directory header (PK\x01\x02);
        # the general-purpose flag is 8 bytes into either header.
        for hdr_len, sig in ((30, b"PK\x03\x04"), (46, b"PK\x01\x02")):
            start = pos - hdr_len
            if start >= 0 and bytes(raw[start:start + 4]) == sig:
                raw[start + 8] |= 0x01
                flipped += 1
        pos = raw.find(target, pos + 1)
    assert flipped == 2
    c = make_client(tmp_path)
    _, r = _redact_zip(c, bytes(raw))
    assert r.status_code == 422
    assert r.json()["error_reason"] == "encrypted_entry"


def test_bad_log_line_rejected(tmp_path):
    blob = make_zip({"a.jsonl": b'{"ok":1}\nthis is not json\n'})
    c = make_client(tmp_path)
    _, r = _redact_zip(c, blob)
    assert r.status_code == 422 and r.json()["error_reason"] == "bad_log"
    # blank lines are tolerated and do not trigger bad_log
    good = make_zip({"a.jsonl": b'{"ok":1}\n\n  \n{"ok":2}\n'})
    c2 = make_client(tmp_path / "other")
    tid2, r2 = _redact_zip(c2, good)
    assert r2.status_code == 200
    assert r2.json()["log_lines"] == 2


def test_bad_zip_rejected(tmp_path):
    c = make_client(tmp_path)
    tid = publish_package(c, b"this is not a zip at all")
    r = c.post(f"/api/tasks/{tid}/redact")
    assert r.status_code == 422 and r.json()["error_reason"] == "bad_zip"


def test_size_cap_rejected(tmp_path, monkeypatch):
    monkeypatch.setattr(redact_mod, "MAX_TOTAL_UNCOMPRESSED", 1024)
    blob = make_zip({
        "a.jsonl": b'{"x":1}\n' * 60,   # ~540 bytes
        "b.jsonl": b'{"y":2}\n' * 120,  # ~720 bytes -> cumulative > 1024
    })
    c = make_client(tmp_path)
    _, r = _redact_zip(c, blob)
    assert r.status_code == 422 and r.json()["error_reason"] == "size_limit"
    assert not list((tmp_path / "data" / "redacted").iterdir())


def test_declared_oversize_rejected_without_decompressing(tmp_path, monkeypatch):
    # Entry declares a huge uncompressed size (zip-bomb style header):
    # rejected up front, before any decompression.
    import struct
    monkeypatch.setattr(redact_mod, "MAX_TOTAL_UNCOMPRESSED", 1024)
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("big.jsonl", b"{}\n")
    raw = bytearray(buf.getvalue())
    name = b"big.jsonl"
    pos = raw.find(name)
    patched = 0
    fake_size = struct.pack("<I", 10 * 1024 * 1024)
    while pos != -1:
        # uncompressed size sits at offset 18 in the 30-byte local header
        # and offset 24 in the 46-byte central-directory header.
        for hdr_len, size_off, sig in (
            (30, 18, b"PK\x03\x04"),
            (46, 24, b"PK\x01\x02"),
        ):
            start = pos - hdr_len
            if start >= 0 and bytes(raw[start:start + 4]) == sig:
                raw[start + size_off:start + size_off + 4] = fake_size
                patched += 1
        pos = raw.find(name, pos + 1)
    assert patched == 2
    c = make_client(tmp_path)
    _, r = _redact_zip(c, bytes(raw))
    assert r.status_code == 422 and r.json()["error_reason"] == "size_limit"


# --------------------------------------------------- verification same file

def test_source_size_mismatch_rejected(tmp_path):
    blob = make_zip({"a.jsonl": b"{}\n"})
    c = make_client(tmp_path)
    tid = publish_package(c, blob)
    # Tamper the published file after registration; verify must catch it.
    p = tmp_path / "data" / "published" / tid
    p.write_bytes(blob + b"extra")
    r = c.post(f"/api/tasks/{tid}/redact")
    assert r.status_code == 409
    assert r.json()["detail"].startswith("source verification failed (size_mismatch)")
    assert not list((tmp_path / "data" / "redacted").iterdir())


def test_source_sha_mismatch_rejected(tmp_path):
    blob1 = make_zip({"a.jsonl": b'{"v":1}\n'})
    blob2 = make_zip({"a.jsonl": b'{"v":2}\n'})
    assert len(blob1) == len(blob2) or True
    c = make_client(tmp_path)
    tid = publish_package(c, blob1)
    p = tmp_path / "data" / "published" / tid
    # Replace with different content; pad to the same length if needed.
    replacement = blob2 + b" " * max(0, len(blob1) - len(blob2))
    replacement = replacement[:len(blob1)] if len(replacement) > len(blob1) else replacement
    p.write_bytes(replacement)
    r = c.post(f"/api/tasks/{tid}/redact")
    assert r.status_code == 409
    assert "sha256_mismatch" in r.json()["detail"]


# ---------------------------------------------------- concurrency & recovery

def test_concurrent_redaction_single_artifact(tmp_path):
    blob = make_zip({"a.jsonl": b'{"token":"x"}\n'})
    c = make_client(tmp_path)
    tid = publish_package(c, blob)
    results = []

    def fire():
        with TestClient(create_app(tmp_path / "data")) as cc:
            results.append(cc.post(f"/api/tasks/{tid}/redact").status_code)

    threads = [threading.Thread(target=fire) for _ in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert results == [200] * 4
    redacted = list((tmp_path / "data" / "redacted").iterdir())
    assert len(redacted) == 1  # exactly one registered complete copy
    st = c.get(f"/api/tasks/{tid}/redact").json()
    assert st["state"] == "ready"


def test_redaction_idempotent_after_ready(tmp_path):
    blob = make_zip({"a.jsonl": b"{}\n"})
    c = make_client(tmp_path)
    tid = publish_package(c, blob)
    first = c.post(f"/api/tasks/{tid}/redact").json()
    second = c.post(f"/api/tasks/{tid}/redact").json()
    assert first["redaction_id"] == second["redaction_id"]
    assert second["state"] == "ready"
    assert len(list((tmp_path / "data" / "redacted").iterdir())) == 1


def test_disk_failure_retryable(tmp_path, monkeypatch):
    blob = make_zip({"a.jsonl": b"{}\n"})
    c = make_client(tmp_path)
    tid = publish_package(c, blob)

    def boom(src, dst):
        raise OSError("disk full")

    monkeypatch.setattr(storage_mod, "replace", boom)
    r = c.post(f"/api/tasks/{tid}/redact")
    assert r.status_code == 500
    assert not (tmp_path / "data" / "redacted" / tid).exists()
    st = c.get(f"/api/tasks/{tid}/redact").json()
    assert st["state"] == "failed" and st["error_reason"] == "disk_write_failed"

    monkeypatch.undo()
    r2 = c.post(f"/api/tasks/{tid}/redact")
    assert r2.status_code == 200 and r2.json()["state"] == "ready"
    assert c.get(f"/api/tasks/{tid}/redacted/download").status_code == 200


def test_content_rejection_retry_keeps_rejecting(tmp_path):
    bad = make_zip({"a.jsonl": b"not json\n"})
    c = make_client(tmp_path)
    tid = publish_package(c, bad)
    assert c.post(f"/api/tasks/{tid}/redact").status_code == 422
    # Retrying the same bad source cannot produce a copy.
    again = c.post(f"/api/tasks/{tid}/redact")
    assert again.status_code == 422
    assert not (tmp_path / "data" / "redacted" / tid).exists()


def test_restart_recovers_interrupted_job(tmp_path):
    blob = make_zip({"a.jsonl": b"{}\n"})
    c1 = make_client(tmp_path)
    tid = publish_package(c1, blob)
    # Simulate a crash mid-run: insert a processing row and an orphan file.
    import sqlite3
    db = tmp_path / "data" / "uploader.db"
    conn = sqlite3.connect(db)
    conn.execute(
        "INSERT INTO redaction_jobs (id, task_id, state, created_at)"
        " VALUES ('j1', ?, 'processing', '2026-01-01T00:00:00+00:00')", (tid,))
    conn.commit()
    conn.close()
    red_dir = tmp_path / "data" / "redacted"
    red_dir.mkdir(parents=True, exist_ok=True)
    (red_dir / tid).write_bytes(b"orphan partial")

    c2 = make_client(tmp_path)  # startup recovery runs here
    st = c2.get(f"/api/tasks/{tid}/redact").json()
    assert st["state"] == "failed" and st["error_reason"] == "interrupted"
    assert not (red_dir / tid).exists()  # orphan removed, no downloadable copy

    r = c2.post(f"/api/tasks/{tid}/redact")
    assert r.status_code == 200 and r.json()["state"] == "ready"
    assert c2.get(f"/api/tasks/{tid}/redacted/download").status_code == 200


def test_no_jsonl_entries_produces_empty_zip(tmp_path):
    blob = make_zip({"readme.txt": b"hello", "data.bin": b"\x00\x01"})
    c = make_client(tmp_path)
    tid = publish_package(c, blob)
    r = c.post(f"/api/tasks/{tid}/redact")
    assert r.status_code == 200
    assert r.json()["entries"] == 0 and r.json()["log_lines"] == 0
    dl = c.get(f"/api/tasks/{tid}/redacted/download")
    with zipfile.ZipFile(io.BytesIO(dl.content)) as z:
        assert z.namelist() == []


def test_real_32mib_cap_with_compressible_archive(tmp_path):
    # ~33 MiB of highly compressible JSONL: the ZIP itself stays small while
    # the cumulative *uncompressed* budget crosses the real 32 MiB constant.
    line = json.dumps({"token": "x", "pad": "A" * 200}).encode() + b"\n"
    need = redact_mod.MAX_TOTAL_UNCOMPRESSED // len(line) + 10
    blob = make_zip({"big.jsonl": line * need})
    assert len(blob) < 2 * 1024 * 1024  # archive itself is small
    c = make_client(tmp_path)
    tid = publish_package(c, blob)
    r = c.post(f"/api/tasks/{tid}/redact")
    assert r.status_code == 422 and r.json()["error_reason"] == "size_limit"
    assert not list((tmp_path / "data" / "redacted").iterdir())


def test_just_under_cap_succeeds(tmp_path):
    line = b'{"ok":1,"pad":"' + b"A" * 1000 + b'"}\n'  # ~1016 bytes each
    need = redact_mod.MAX_TOTAL_UNCOMPRESSED // len(line)
    blob = make_zip({"big.jsonl": line * need})
    c = make_client(tmp_path)
    tid = publish_package(c, blob)
    r = c.post(f"/api/tasks/{tid}/redact")
    assert r.status_code == 200, r.text
    assert r.json()["state"] == "ready"
