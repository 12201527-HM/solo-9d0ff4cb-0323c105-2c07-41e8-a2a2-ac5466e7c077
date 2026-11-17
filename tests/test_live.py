"""Live multi-process tests: two uvicorn processes share one data dir.

Covers: concurrent chunk uploads (incl. duplicate and conflicting content),
concurrent finalize from both processes, kill/restart mid-upload, and that
published packages remain downloadable after restarts. Also covers
cross-process concurrent redaction (one artifact only), redaction restart
recovery, and redaction rejections over real HTTP.

Run:  .venv/bin/python -m pytest tests/test_live.py -v
"""
import hashlib
import io
import json
import os
import random
import socket
import subprocess
import sys
import time
import zipfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import httpx
import pytest

ROOT = Path(__file__).resolve().parents[1]
CHUNK = 1024 * 1024


def free_port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


class Server:
    def __init__(self, data_dir: Path, log_dir: Path):
        self.port = free_port()
        self.base = f"http://127.0.0.1:{self.port}"
        env = dict(os.environ, DATA_DIR=str(data_dir), PYTHONPATH=str(ROOT))
        self.log = open(log_dir / f"server-{self.port}.log", "wb")
        self.proc = subprocess.Popen(
            [sys.executable, "-m", "uvicorn", "app.main:app",
             "--host", "127.0.0.1", "--port", str(self.port)],
            env=env, cwd=str(ROOT), stdout=self.log, stderr=subprocess.STDOUT,
        )

    def wait_ready(self, timeout=30.0):
        deadline = time.time() + timeout
        while time.time() < deadline:
            if self.proc.poll() is not None:
                raise RuntimeError(f"server on {self.port} exited early")
            try:
                if httpx.get(self.base + "/api/health", timeout=1).status_code == 200:
                    return
            except Exception:
                pass
            time.sleep(0.2)
        raise TimeoutError(f"server on {self.port} not ready")

    def kill(self):
        self.proc.kill()
        self.proc.wait()
        self.log.close()

    def stop(self):
        self.proc.terminate()
        self.proc.wait(timeout=10)
        self.log.close()


def sha256(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def create_task(client: httpx.Client, base: str, data: bytes) -> str:
    r = client.post(f"{base}/api/tasks", json={
        "filename": "diag.tar.gz", "size": len(data), "sha256": sha256(data)})
    assert r.status_code == 201, r.text
    return r.json()["task_id"]


def put_chunk(client: httpx.Client, base: str, tid: str, i: int, payload: bytes):
    return client.put(f"{base}/api/tasks/{tid}/chunks/{i}", content=payload)


def test_two_processes_concurrent_upload_and_finalize(tmp_path):
    data_dir = tmp_path / "data"
    s1, s2 = Server(data_dir, tmp_path), Server(data_dir, tmp_path)
    try:
        s1.wait_ready()
        s2.wait_ready()
        data = random.Random(7).randbytes(5 * CHUNK + 999)  # 6 chunks
        chunks = [data[i:i + CHUNK] for i in range(0, len(data), CHUNK)]

        with httpx.Client(timeout=30) as client:
            tid = create_task(client, s1.base, data)

            # 两个进程并发上传：正常分块 + 同内容重复分块
            jobs = []
            for i, c in enumerate(chunks):
                jobs.append((s1.base if i % 2 == 0 else s2.base, i, c))
            # 同内容重传（打到另一个进程）
            for i in range(3):
                jobs.append((s2.base if i % 2 == 0 else s1.base, i, chunks[i]))

            def send(job):
                base, i, payload = job
                return put_chunk(client, base, tid, i, payload)

            with ThreadPoolExecutor(max_workers=9) as ex:
                results = list(ex.map(send, jobs))
            assert all(r.status_code == 200 for r in results), \
                [r.text for r in results]

            st = client.get(f"{s2.base}/api/tasks/{tid}").json()
            assert st["received_count"] == 6 and st["missing_chunks"] == []

            # 异内容重传：拒绝且保留原块
            evil = bytearray(chunks[0])
            evil[0] ^= 0xFF
            r = put_chunk(client, s2.base, tid, 0, bytes(evil))
            assert r.status_code == 409

            # 两个进程并发提交同一任务
            with ThreadPoolExecutor(max_workers=2) as ex:
                futs = [ex.submit(client.post, f"{b}/api/tasks/{tid}/finalize")
                        for b in (s1.base, s2.base)]
                finals = [f.result() for f in futs]
            assert all(r.status_code == 200 for r in finals), \
                [r.text for r in finals]
            assert all(r.json()["state"] == "published" for r in finals)

            # 两个进程下载到的成品一致且正确；磁盘上只有一份成品
            for base in (s1.base, s2.base):
                dl = client.get(f"{base}/api/tasks/{tid}/download")
                assert dl.status_code == 200 and dl.content == data
            published = list((data_dir / "published").iterdir())
            assert len(published) == 1
            assert published[0].read_bytes() == data
    finally:
        s1.stop()
        s2.stop()


def test_kill_restart_mid_upload_and_published_survives(tmp_path):
    data_dir = tmp_path / "data"
    data = random.Random(11).randbytes(3 * CHUNK + 1)  # 4 chunks
    chunks = [data[i:i + CHUNK] for i in range(0, len(data), CHUNK)]

    s1 = Server(data_dir, tmp_path)
    s1.wait_ready()
    with httpx.Client(timeout=30) as client:
        tid = create_task(client, s1.base, data)
        assert put_chunk(client, s1.base, tid, 0, chunks[0]).status_code == 200
        assert put_chunk(client, s1.base, tid, 1, chunks[1]).status_code == 200
    s1.kill()  # 模拟进程崩溃（kill -9）

    s2 = Server(data_dir, tmp_path)
    try:
        s2.wait_ready()
        with httpx.Client(timeout=30) as client:
            st = client.get(f"{s2.base}/api/tasks/{tid}").json()
            assert st["received_chunks"] == [0, 1]  # 已收分块保留
            assert put_chunk(client, s2.base, tid, 2, chunks[2]).status_code == 200
            assert put_chunk(client, s2.base, tid, 3, chunks[3]).status_code == 200
            r = client.post(f"{s2.base}/api/tasks/{tid}/finalize")
            assert r.status_code == 200 and r.json()["state"] == "published"
    finally:
        s2.kill()  # 发布后再崩溃

    s3 = Server(data_dir, tmp_path)
    try:
        s3.wait_ready()
        with httpx.Client(timeout=30) as client:
            dl = client.get(f"{s3.base}/api/tasks/{tid}/download")
            assert dl.status_code == 200 and dl.content == data  # 已发布仍可下载
    finally:
        s3.stop()


def test_concurrent_duplicate_same_chunk_across_processes(tmp_path):
    """Same chunk, same content, raced from two processes: all 200, one record."""
    data_dir = tmp_path / "data"
    s1, s2 = Server(data_dir, tmp_path), Server(data_dir, tmp_path)
    try:
        s1.wait_ready()
        s2.wait_ready()
        data = random.Random(3).randbytes(CHUNK)
        with httpx.Client(timeout=30) as client:
            tid = create_task(client, s1.base, data)
            with ThreadPoolExecutor(max_workers=2) as ex:
                r1 = ex.submit(put_chunk, client, s1.base, tid, 0, data)
                r2 = ex.submit(put_chunk, client, s2.base, tid, 0, data)
                results = [r1.result(), r2.result()]
            assert all(r.status_code == 200 for r in results)
            st = client.get(f"{s1.base}/api/tasks/{tid}").json()
            assert st["received_chunks"] == [0]
            assert client.post(f"{s2.base}/api/tasks/{tid}/finalize").json()[
                "state"] == "published"
            assert client.get(f"{s1.base}/api/tasks/{tid}/download").content == data
    finally:
        s1.stop()
        s2.stop()


# ------------------------------------------------------------ redaction live

def make_zip(entries: dict) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for name, data in entries.items():
            z.writestr(name, data)
    return buf.getvalue()


def publish_zip(client: httpx.Client, base: str, blob: bytes) -> str:
    r = client.post(f"{base}/api/tasks", json={
        "filename": "diag.zip", "size": len(blob), "sha256": hashlib.sha256(blob).hexdigest()})
    assert r.status_code == 201, r.text
    tid = r.json()["task_id"]
    total = (len(blob) + CHUNK - 1) // CHUNK
    for i in range(total):
        rr = client.put(f"{base}/api/tasks/{tid}/chunks/{i}",
                        content=blob[i * CHUNK:(i + 1) * CHUNK])
        assert rr.status_code == 200, rr.text
    fr = client.post(f"{base}/api/tasks/{tid}/finalize")
    assert fr.status_code == 200, fr.text
    return tid


def test_redaction_concurrent_across_processes_single_artifact(tmp_path):
    """Two processes race the redaction POST: one complete registered copy."""
    data_dir = tmp_path / "data"
    s1, s2 = Server(data_dir, tmp_path), Server(data_dir, tmp_path)
    try:
        s1.wait_ready()
        s2.wait_ready()
        blob = make_zip({
            "a.jsonl": json.dumps({"token": "secret", "n": 1}).encode() + b"\n",
            "b.jsonl": json.dumps({"PASSWORD": "p"}).encode() + b"\n",
            "note.txt": b"excluded attachment",
        })
        with httpx.Client(timeout=30) as client:
            tid = publish_zip(client, s1.base, blob)
            with ThreadPoolExecutor(max_workers=4) as ex:
                futs = [ex.submit(client.post, f"{b}/api/tasks/{tid}/redact")
                        for b in (s1.base, s2.base, s1.base, s2.base)]
                results = [f.result() for f in futs]
            assert all(r.status_code == 200 for r in results), [r.text for r in results]
            ids = {r.json()["redaction_id"] for r in results}
            assert len(ids) == 1

            # Exactly one artifact on disk, downloadable from both processes.
            redacted = list((data_dir / "redacted").iterdir())
            assert len(redacted) == 1
            for base in (s1.base, s2.base):
                dl = client.get(f"{base}/api/tasks/{tid}/redacted/download")
                assert dl.status_code == 200
                with zipfile.ZipFile(io.BytesIO(dl.content)) as z:
                    assert sorted(z.namelist()) == ["a.jsonl", "b.jsonl"]
                    line = json.loads(z.read("a.jsonl").strip())
                    assert line["token"] == "[REDACTED]"
            # Original package remains intact and downloadable.
            assert client.get(f"{s2.base}/api/tasks/{tid}/download").content == blob
    finally:
        s1.stop()
        s2.stop()


def test_redaction_rejection_then_retry_after_restart(tmp_path):
    """Bad JSONL is rejected over HTTP with no copy; restart keeps it retryable."""
    data_dir = tmp_path / "data"
    s1 = Server(data_dir, tmp_path)
    try:
        s1.wait_ready()
        with httpx.Client(timeout=30) as client:
            bad = make_zip({"a.jsonl": b"{}\nnot-json\n"})
            tid = publish_zip(client, s1.base, bad)
            r = client.post(f"{s1.base}/api/tasks/{tid}/redact")
            assert r.status_code == 422
            assert r.json()["error_reason"] == "bad_log"
            assert not (data_dir / "redacted" / tid).exists()
            assert client.get(
                f"{s1.base}/api/tasks/{tid}/redacted/download").status_code == 409
    finally:
        s1.kill()

    s2 = Server(data_dir, tmp_path)
    try:
        s2.wait_ready()
        with httpx.Client(timeout=30) as client:
            # Failed state survives restart; retrying the same bad source
            # still refuses, with no downloadable artifact.
            r = client.post(f"{s2.base}/api/tasks/{tid}/redact")
            assert r.status_code == 422 and r.json()["error_reason"] == "bad_log"
            assert not (data_dir / "redacted" / tid).exists()
            # A 'processing' crash is recovered into retryable failed state.
            import sqlite3
            conn = sqlite3.connect(data_dir / "uploader.db")
            conn.execute(
                "UPDATE redaction_jobs SET state = 'processing' WHERE task_id = ?",
                (tid,))
            conn.commit()
            conn.close()
    finally:
        s2.kill()

    s3 = Server(data_dir, tmp_path)
    try:
        s3.wait_ready()
        with httpx.Client(timeout=30) as client:
            st = client.get(f"{s3.base}/api/tasks/{tid}/redact").json()
            assert st["state"] == "failed" and st["error_reason"] == "interrupted"
            r = client.post(f"{s3.base}/api/tasks/{tid}/redact")
            assert r.status_code == 422  # content still bad, still no copy
            assert not (data_dir / "redacted" / tid).exists()
    finally:
        s3.stop()


def test_redaction_ready_survives_restart(tmp_path):
    data_dir = tmp_path / "data"
    s1 = Server(data_dir, tmp_path)
    try:
        s1.wait_ready()
        with httpx.Client(timeout=30) as client:
            blob = make_zip({"a.jsonl": b'{"authorization": "Bearer z"}\n'})
            tid = publish_zip(client, s1.base, blob)
            r = client.post(f"{s1.base}/api/tasks/{tid}/redact")
            assert r.status_code == 200 and r.json()["state"] == "ready"
    finally:
        s1.kill()

    s2 = Server(data_dir, tmp_path)
    try:
        s2.wait_ready()
        with httpx.Client(timeout=30) as client:
            dl = client.get(f"{s2.base}/api/tasks/{tid}/redacted/download")
            assert dl.status_code == 200
            with zipfile.ZipFile(io.BytesIO(dl.content)) as z:
                assert json.loads(z.read("a.jsonl").strip()) == {
                    "authorization": "[REDACTED]"}
    finally:
        s2.stop()
