"""Exercise competing transitions at the boundaries where data can be lost."""

from __future__ import annotations

import logging
from pathlib import Path

import pytest

from tests.conftest import make_request
from tests.server_factory import make_server
from tests.test_runtime_boundaries import (
    _ClientSocketStub,
    _ExecutorStub,
    _lifecycle_factory,
    _ListenerStub,
    _TLSStub,
)
from xferry.http import HTTPResponse
from xferry.storage import UploadStorageService


def test_stop_during_setup_never_announces_readiness() -> None:
    listener = _ListenerStub()
    lifecycle = _lifecycle_factory(tls=_TLSStub(), listener=listener)
    ready = []
    lifecycle._setup_tls = lifecycle.stop
    lifecycle._on_started = lambda: ready.append(True)
    lifecycle.start()
    assert not ready and not lifecycle.running
    assert not listener.timeouts


def test_repeated_start_does_not_reopen_closed_admission_or_leak() -> None:
    tls = _TLSStub()
    executor = _ExecutorStub()
    lifecycle = _lifecycle_factory(tls=tls, listener=_ListenerStub(), executor=executor)
    lifecycle.start()
    with pytest.raises(RuntimeError, match="single-use"):
        lifecycle.start()
    assert not lifecycle.running
    assert tls.setup_calls == tls.cleanup_calls == len(executor.shutdown_calls) == 1


def test_publish_success_survives_temp_cleanup_error(tmp_path, monkeypatch, caplog):
    storage = UploadStorageService(tmp_path)
    original = Path.unlink

    def unlink(path, **kwargs):
        if storage.is_service_temp_path(path):
            raise PermissionError("synthetic")
        return original(path, **kwargs)

    monkeypatch.setattr(Path, "unlink", unlink)
    path = tmp_path / "ordinary.txt"
    assert storage.publish_bytes(path, b"saved") == path
    assert path.read_bytes() == b"saved"
    assert "temporary upload" in caplog.text
    assert path.name not in caplog.text


@pytest.mark.parametrize("action", ["load", "list", "delete"])
def test_note_snapshot_and_delete_checks_share_writer_lock(tmp_path, monkeypatch, action):
    server = make_server(root_dir=tmp_path, quiet=True)
    service = server._get_notepad_service()
    note_id = "a" * 32
    path = server.notes_dir / f"{note_id}.enc"
    path.write_bytes(b"stored")
    original = Path.exists
    record = service._note_record
    observed = []

    def exists(target):
        if target == path:
            observed.append(server._notes_lock.locked())
        return original(target)

    def read_record(*args):
        observed.append(server._notes_lock.locked())
        return record(*args)

    monkeypatch.setattr(Path, "exists", exists)
    monkeypatch.setattr(service, "_note_record", read_record)
    if action == "list":
        assert service.list_notes().notes
    elif action == "load":
        service.load_note(note_id)
    else:
        service.delete_note(note_id)
    assert observed and all(observed)


def test_claim_cleanup_cannot_remove_a_replacement_or_serve_its_bytes(tmp_path):
    server = make_server(root_dir=tmp_path, quiet=True)
    path = server._write_smuggle_temp_artifact(b"old", ".html")
    url = "/uploads/" + path.name
    response = server.handle_get(make_request("GET", url))
    assert response.status_code == 200
    assert server.handle_delete(make_request("DELETE", url)).status_code == 200
    assert server._publish_ordinary_upload(path, b"new") == path
    sock = _ClientSocketStub()
    try:
        server._send_response(response, sock, {})
    except OSError:
        pass
    assert b"new" not in sock.sent
    assert path.read_bytes() == b"new"


@pytest.mark.parametrize("boundary", ["shutdown", "eviction", "restart"])
def test_automatic_cleanup_rechecks_file_identity(tmp_path, boundary):
    server = make_server(root_dir=tmp_path, quiet=True)
    path = server._write_smuggle_temp_artifact(b"old", ".html")
    replacement = path.with_suffix(".new")
    replacement.write_bytes(b"new")
    replacement.replace(path)
    if boundary == "restart":
        server = make_server(root_dir=tmp_path, quiet=True)
    elif boundary == "shutdown":
        server.handler_context.smuggle_temp.remove_all_registered()
    else:
        server.cleanup_smuggle_temp_artifacts(remove_all=True)
    assert path.read_bytes() == b"new"
    assert not server.handler_context.smuggle_temp.contains(path)


def test_startup_distinguishes_owned_and_unproven_files(tmp_path, caplog):
    server = make_server(root_dir=tmp_path, quiet=True)
    proven = server._write_smuggle_temp_artifact(b"old", ".html")
    ordinary = server.upload_dir / "smuggle_0123456789abcdef.html"
    ordinary.write_bytes(b"private")
    with caplog.at_level(logging.WARNING):
        restarted = make_server(root_dir=tmp_path, quiet=True)
    assert not proven.exists()
    assert ordinary.read_bytes() == b"private"
    assert restarted.get_smuggle_temp_usage().file_count == 0
    assert "ownership" in caplog.text and ordinary.name not in caplog.text


def test_response_cannot_send_second_status_after_commit(tmp_path, monkeypatch):
    server = make_server(root_dir=tmp_path, quiet=True)

    def late_failure(response, sock, options):
        server.__class__._send_response(server, response, sock, options)
        raise OSError("lost connection")

    monkeypatch.setattr(server, "_send_response", late_failure)
    sock = _ClientSocketStub()
    raw = b"PING / HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n"
    assert not server._process_request(raw, sock, ("127.0.0.1", 1234), 1)
    assert len(sock.sent) == 1
    assert sock.sent[0].startswith(b"HTTP/1.1 200")


def test_missing_stream_before_commit_returns_one_error_and_runs_cleanup(tmp_path, monkeypatch):
    server = make_server(root_dir=tmp_path, quiet=True)
    path = server.upload_dir / "ordinary.txt"
    path.write_bytes(b"data")
    response = HTTPResponse()
    cleaned = []
    response.set_file(path, "text/plain", stream_cleanup=lambda: cleaned.append(True))
    path.unlink()
    monkeypatch.setattr(server, "_dispatch_handler", lambda request: response)
    sock = _ClientSocketStub()
    raw = b"GET /ordinary.txt HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n"
    assert not server._process_request(raw, sock, ("127.0.0.1", 1234), 1)
    assert len(sock.sent) == 1
    assert sock.sent[0].startswith(b"HTTP/1.1 500")
    assert cleaned == [True]


def test_unlink_failure_consumes_stream_and_retries_only_cleanup(tmp_path, monkeypatch):
    server = make_server(root_dir=tmp_path, quiet=True)
    path = server._write_smuggle_temp_artifact(b"old", ".html")
    request = make_request("GET", "/uploads/" + path.name)
    response = server.handle_get(request)
    assert response.stream_cleanup is not None
    original = Path.unlink

    def deny_artifact(target, **kwargs):
        if target == path:
            raise PermissionError
        return original(target, **kwargs)

    with monkeypatch.context() as scoped:
        scoped.setattr(Path, "unlink", deny_artifact)
        response.close_stream()
        assert path.exists()
        assert server.handle_get(request).status_code == 404
    assert server.cleanup_smuggle_temp_artifacts() == 1
    assert not path.exists()


def test_stream_replacement_and_iterator_failure_release_cleanup_once(tmp_path):
    response = HTTPResponse()
    cleaned = []
    path = tmp_path / "download"
    path.write_bytes(b"one")
    response.set_file(path, "text/plain", stream_cleanup=lambda: cleaned.append("file"))

    def chunks():
        try:
            yield b"two"
        finally:
            raise OSError("failed to close")

    iterator = chunks()
    response.set_iterator(
        iterator, "text/plain", content_length=3, stream_cleanup=lambda: cleaned.append("iter")
    )
    next(iterator)
    with pytest.raises(OSError, match="failed to close"):
        response.set_body(b"three")
    response.close_stream()
    assert not response.is_streaming and cleaned == ["file", "iter"]


@pytest.mark.parametrize("operation", ["corrupt", "missing", "modified"])
def test_restart_preserves_artifacts_without_matching_proof(tmp_path, operation, caplog):
    server = make_server(root_dir=tmp_path, quiet=True)
    path = server._write_smuggle_temp_artifact(b"old", ".html")
    receipt = server.state.transfer / "artifacts" / path.name
    if operation == "corrupt":
        receipt.write_bytes(b"v1 incomplete")
    elif operation == "missing":
        receipt.unlink()
    else:
        path.write_bytes(b"changed")
    restarted = make_server(root_dir=tmp_path, quiet=True)
    assert path.exists()
    assert "ownership" in caplog.text
    assert path.name not in caplog.text
    assert restarted.get_smuggle_temp_usage().file_count == 0
    response = restarted.handle_get(make_request("GET", "/uploads/" + path.name))
    assert response.headers["Content-Type"] == "application/octet-stream"
    assert response.stream_cleanup is None


@pytest.mark.parametrize(
    "raw",
    [
        b"PING / HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
        b"BROKEN\r\n\r\n",
    ],
)
def test_partial_write_never_retries_with_a_different_response(tmp_path, raw):
    server = make_server(root_dir=tmp_path, quiet=True)

    class PartialSocket(_ClientSocketStub):
        def sendall(self, data: bytes) -> None:
            self.sent.append(data[:12])
            raise ConnectionError("partial send")

    sock = PartialSocket()
    assert not server._process_request(raw, sock, ("127.0.0.1", 1234), 1)
    assert len(sock.sent) == 1


def test_failed_exclusive_upload_open_cannot_clean_an_unowned_name(tmp_path, monkeypatch):
    storage = UploadStorageService(tmp_path)
    existing = tmp_path / f".upload-tmp-{'a' * 32}.tmp"
    existing.write_bytes(b"preserve")
    original = Path.open

    def deny(path, *args, **kwargs):
        if path == existing and args and args[0] == "xb":
            raise PermissionError
        return original(path, *args, **kwargs)

    monkeypatch.setattr("xferry.storage.secrets.token_hex", lambda _: "a" * 32)
    monkeypatch.setattr(Path, "open", deny)
    with pytest.raises(PermissionError):
        storage.publish_bytes(tmp_path / "new", b"new")
    assert existing.read_bytes() == b"preserve"


def test_new_claim_survives_late_callback_for_the_same_name(tmp_path, monkeypatch):
    server = make_server(root_dir=tmp_path, quiet=True)
    store = server._smuggle_store()
    monkeypatch.setattr(store, "_token_factory", lambda _: "a" * 16)
    path = store.write(b"one", ".html")
    url = "/uploads/" + path.name
    first = server.handle_get(make_request("GET", url))
    assert first.stream_cleanup is not None
    assert server.handle_delete(make_request("DELETE", url)).status_code == 200
    assert store.write(b"two", ".html") == path
    second = server.handle_get(make_request("GET", url))
    first.stream_cleanup()
    first.stream_cleanup()
    assert path.read_bytes() == b"two"
    assert server.handle_get(make_request("GET", url)).status_code == 404
    sock = _ClientSocketStub()
    server._send_response(second, sock, {})
    assert sock.sent[-1] == b"two"
    assert not path.exists()


def test_receipt_failure_rolls_back_only_its_own_generation(tmp_path, monkeypatch):
    server = make_server(root_dir=tmp_path, quiet=True)
    original = Path.open
    receipts = server.state.transfer / "artifacts"

    def fail_record(path, *args, **kwargs):
        if path.parent == receipts:
            replacement = server.upload_dir / "replacement"
            replacement.write_bytes(b"preserve")
            replacement.replace(server.upload_dir / path.name)
            raise PermissionError
        return original(path, *args, **kwargs)

    monkeypatch.setattr(Path, "open", fail_record)
    with pytest.raises(PermissionError):
        server._write_smuggle_temp_artifact(b"old", ".html")
    assert [item.read_bytes() for item in server.upload_dir.glob("smuggle_*")] == [b"preserve"]
    assert not server.handler_context.smuggle_temp.snapshot()
