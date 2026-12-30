"""Starts the real gateway (`agentleisure-guard gateway`) on a free port, in a temporary project, for the tests."""
from __future__ import annotations

import os
import queue
import shutil
import subprocess
import tempfile
import threading
from pathlib import Path

HERE = Path(__file__).resolve()
# This monorepo, then the public repository (package files at its root, this package in python/).
PLACES = (HERE.parents[2] / "agentleisure-guard" / "cli.mjs", HERE.parents[2] / "cli.mjs")


def find_cli() -> Path:
    named = os.environ.get("AGENTLEISURE_GUARD_CLI")
    for path in ([Path(named)] if named else PLACES):
        if path.is_file():
            return path
    raise RuntimeError("agentleisure-guard was not found: set AGENTLEISURE_GUARD_CLI to its cli.mjs")


class Gateway:
    def __init__(self, yaml: str) -> None:
        cli, node = find_cli(), shutil.which("node")
        if node is None:
            raise RuntimeError("these tests need Node.js 20 or newer")
        self._folder = tempfile.TemporaryDirectory(prefix="al-py-")
        root = Path(self._folder.name)
        project = root / "project"
        project.mkdir()
        (project / "agentleisure.yaml").write_text(yaml, encoding="utf-8")
        # A home folder of its own: the journal of this machine stays out of it.
        env = {**os.environ, "HOME": str(root), "USERPROFILE": str(root), "AGENTLEISURE_JOURNAL": str(root / "journal.jsonl")}
        self.process = subprocess.Popen([node, str(cli), "gateway", "--port", "0"], cwd=project, env=env,
                                        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, encoding="utf-8")
        output = self.process.stdout
        assert output is not None
        lines: queue.Queue[str] = queue.Queue()
        threading.Thread(target=lambda: [lines.put(line) for line in output], daemon=True).start()
        try:
            first = lines.get(timeout=30)
            if " on http://" not in first:
                raise RuntimeError(f"the gateway did not start: {first}")
        except BaseException:
            self.close()
            raise
        self.url = first.split(" on ", 1)[1].split()[0]

    def close(self) -> None:
        self.process.kill()
        self.process.wait(timeout=10)
        self._folder.cleanup()
