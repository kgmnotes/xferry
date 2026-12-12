"""Narrow runtime dependencies shared by built-in HTTP handlers."""

from __future__ import annotations

import logging
import threading
from _thread import LockType
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Literal

from ..file_identity import FileIdentity
from ..metrics import MetricsCollector
from ..storage import UploadStorageService

if TYPE_CHECKING:
    from ..encrypted_storage import EncryptedStorageService


logger = logging.getLogger("xferry")


@dataclass(slots=True)
class _Artifact:
    identity: FileIdentity
    phase: Literal["available", "claimed", "cleanup_pending"] = "available"


class SmuggleTempRegistry:
    """Bind registrations and stream claims to one generation under the coordinator lock."""

    def __init__(self, paths: set[str], receipts: Path | None = None) -> None:
        self._paths = paths
        self._receipts = receipts
        # The host's path index remains a compatibility view, never proof of ownership.
        self._artifacts: dict[str, _Artifact] = {}

    @staticmethod
    def _proof(path: Path, identity: FileIdentity) -> bytes:
        directory = path.parent.stat()
        fields = (directory.st_dev, directory.st_ino, *identity)
        return f"v1 {path.name} {' '.join(map(str, fields))}\n".encode("ascii")

    def register(self, path: Path, identity: FileIdentity) -> None:
        """Publish the private receipt before exposing the one-shot registration."""
        if FileIdentity.from_stat(path.lstat()) != identity:
            raise OSError("Temporary file changed during publication")
        if self._receipts is not None:
            self._receipts.mkdir(mode=0o700, exist_ok=True)
            if self._receipts.is_symlink():
                raise OSError("Unsafe artifact state directory")
            with (self._receipts / path.name).open("xb") as receipt:
                receipt.write(self._proof(path, identity))
        self._artifacts[str(path)] = _Artifact(identity)
        self._paths.add(str(path))

    def recover(self, path: Path) -> bool:
        """Restore only exact receipts. Torn, missing or malformed records prove nothing."""
        if self._receipts is None or self._receipts.is_symlink():
            return False
        receipt = self._receipts / path.name
        try:
            identity = FileIdentity.from_stat(path.lstat())
            if not identity.inode or receipt.is_symlink() or not receipt.is_file():
                return False
            proof = self._proof(path, identity)
            with receipt.open("rb") as source:
                if source.read(len(proof) + 1) != proof:
                    return False
        except OSError:
            return False
        self._artifacts[str(path)] = _Artifact(identity, "cleanup_pending")
        self._paths.add(str(path))
        return True

    def contains(self, path: str | Path) -> bool:
        key = str(path)
        artifact = self._artifacts.get(key)
        if artifact is None:
            return False
        try:
            current = FileIdentity.from_stat(Path(path).lstat())
        except FileNotFoundError:
            self.discard(path)
            return False
        except OSError:
            return False
        if artifact.identity != current:
            self.discard(path)
            return False
        return True

    def add(self, path: str | Path) -> None:
        """Explicitly register an existing file in an embedded host."""
        self.register(Path(path), FileIdentity.from_stat(Path(path).lstat()))

    def discard(self, path: str | Path) -> None:
        key = str(path)
        self._paths.discard(key)
        artifact = self._artifacts.pop(key, None)
        if artifact is not None and self._receipts is not None and not self._receipts.is_symlink():
            try:
                (self._receipts / Path(path).name).unlink(missing_ok=True)
            except OSError:
                logger.warning("Could not remove a private artifact receipt")

    def is_claimed(self, path: str | Path) -> bool:
        artifact = self._artifacts.get(str(path))
        return artifact is not None and artifact.phase == "claimed"

    def cleanup_pending(self, path: str | Path) -> bool:
        artifact = self._artifacts.get(str(path))
        return artifact is not None and artifact.phase == "cleanup_pending"

    def claim(self, path: str | Path) -> FileIdentity | None:
        artifact = self._artifacts.get(str(path))
        if artifact is None or artifact.phase != "available" or not self.contains(path):
            return None
        artifact.phase = "claimed"
        return artifact.identity

    def finish(self, path: Path, claim: FileIdentity) -> None:
        """A stale completion cannot consume or discard a subsequent registration."""
        artifact = self._artifacts.get(str(path))
        if artifact is not None and artifact.phase == "claimed" and artifact.identity is claim:
            artifact.phase = "cleanup_pending"
            self.remove(path)

    def remove(self, path: Path) -> bool:
        if self.is_claimed(path) or not self.contains(path):
            return False
        try:
            path.unlink()
        except OSError:
            logger.warning("Could not remove an owned temporary artifact")
            return False
        self.discard(path)
        return True

    def snapshot(self) -> frozenset[str]:
        return frozenset(self._paths)


class SmuggleTempCoordinator:
    """Serialize artifact state changes, never the network stream."""

    def __init__(
        self,
        *,
        lock: LockType | None = None,
        paths: set[str] | None = None,
        receipts: Path | None = None,
    ) -> None:
        self._lock = lock if lock is not None else threading.Lock()
        self._registry = SmuggleTempRegistry(paths if paths is not None else set(), receipts)

    @contextmanager
    def transaction(self) -> Iterator[SmuggleTempRegistry]:
        with self._lock:
            yield self._registry

    def contains(self, path: str | Path) -> bool:
        with self.transaction() as registry:
            return registry.contains(path)

    def discard(self, path: str | Path) -> None:
        with self.transaction() as registry:
            registry.discard(path)

    def snapshot(self) -> frozenset[str]:
        with self.transaction() as registry:
            return registry.snapshot()

    def remove_all_registered(self) -> int:
        with self.transaction() as registry:
            return sum(registry.remove(Path(key)) for key in registry.snapshot())

    def _finish(self, path: Path, claim: FileIdentity) -> None:
        with self.transaction() as registry:
            registry.finish(path, claim)


@dataclass(frozen=True, slots=True)
class HandlerRuntimeContext:
    """Documented built-in handler dependencies for storage and SMUGGLE state."""

    upload_dir: Path
    upload_storage: UploadStorageService
    encrypted_storage: EncryptedStorageService | None
    metrics: MetricsCollector | None
    smuggle_temp: SmuggleTempCoordinator


__all__ = [
    "HandlerRuntimeContext",
    "SmuggleTempCoordinator",
    "SmuggleTempRegistry",
]
