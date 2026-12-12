"""Run the bundled browser workflows against controlled, competing operations."""

from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]


@pytest.mark.parametrize(
    "scenario",
    [
        "workflowStatus",
        "removeQueuedUpload",
        "overlappingDownloads",
        "requestStop",
        "fileMutation",
        "advancedSend",
        "safeCapabilityRead",
        "noteInitRetry",
        "noteListFallback",
        "noteSaveAndRefresh",
        "clearWhileCreating",
        "failedSelectedDelete",
        "lateDelete",
        "lateClear",
    ],
)
def test_ui_transition(scenario: str) -> None:
    completed = subprocess.run(
        ["node", "tests/ui_transitions.cjs", scenario],
        cwd=ROOT,
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )
    assert completed.returncode == 0, completed.stderr or completed.stdout
