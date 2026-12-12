"""Compare filesystem generations without reading file contents."""

from __future__ import annotations

import os
import stat
from typing import NamedTuple


class FileIdentity(NamedTuple):
    device: int
    inode: int
    changed_ns: int
    modified_ns: int
    size: int

    @classmethod
    def from_stat(cls, info: os.stat_result) -> FileIdentity:
        if not stat.S_ISREG(info.st_mode):
            raise OSError("Expected a regular file")
        return cls(info.st_dev, info.st_ino, info.st_ctime_ns, info.st_mtime_ns, info.st_size)
