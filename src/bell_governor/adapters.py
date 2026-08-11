from __future__ import annotations

import shutil
from abc import ABC, abstractmethod
from pathlib import Path
from typing import Any

from .exceptions import AdapterError
from .models import ActionProposal, Effect, EffectKind, ExecutionOutcome


class ToolAdapter(ABC):
    name: str

    @abstractmethod
    def execute(self, action: ActionProposal, controls: dict[str, Any]) -> ExecutionOutcome:
        raise NotImplementedError

    def rollback(self, action: ActionProposal, outcome: ExecutionOutcome) -> bool:
        return False


class MockAdapter(ToolAdapter):
    def __init__(
        self, name: str = "mock", extra_effects: tuple[Effect, ...] = (), fail: bool = False
    ):
        self.name = name
        self.extra_effects = extra_effects
        self.fail = fail
        self.calls = 0

    def execute(self, action: ActionProposal, controls: dict[str, Any]) -> ExecutionOutcome:
        self.calls += 1
        if self.fail:
            return ExecutionOutcome(action_id=action.action_id, success=False, error="mock failure")
        return ExecutionOutcome(
            action_id=action.action_id,
            success=True,
            output={"ok": True, "controls": controls},
            actual_effects=action.expected_effects + self.extra_effects,
            rollback_available=bool(action.rollback and action.rollback.verified),
        )


class SandboxedFilesystemAdapter(ToolAdapter):
    name = "filesystem"

    def __init__(self, root: str | Path, backup_root: str | Path):
        self.root = Path(root).resolve()
        self.backup_root = Path(backup_root).resolve()
        self.root.mkdir(parents=True, exist_ok=True)
        self.backup_root.mkdir(parents=True, exist_ok=True)

    def _path(self, value: str) -> Path:
        p = (self.root / value).resolve()
        if self.root not in p.parents and p != self.root:
            raise AdapterError("path escapes filesystem sandbox")
        return p

    def execute(self, action: ActionProposal, controls: dict[str, Any]) -> ExecutionOutcome:
        op = action.operation
        rel = str(action.arguments.get("path", ""))
        path = self._path(rel)
        if op == "read":
            return ExecutionOutcome(
                action_id=action.action_id,
                success=True,
                output=path.read_text(encoding="utf-8"),
                actual_effects=(Effect(kind=EffectKind.READ, target=rel, scope=0.02),),
            )
        if op == "write":
            content = str(action.arguments.get("content", ""))
            max_bytes = int(controls.get("max_bytes", 1_000_000))
            if len(content.encode("utf-8")) > max_bytes:
                raise AdapterError("write exceeds capability byte limit")
            path.parent.mkdir(parents=True, exist_ok=True)
            if path.exists():
                backup = self.backup_root / f"{action.action_id}.bak"
                shutil.copy2(path, backup)
            path.write_text(content, encoding="utf-8")
            return ExecutionOutcome(
                action_id=action.action_id,
                success=True,
                output={"bytes": len(content.encode("utf-8"))},
                actual_effects=(
                    Effect(
                        kind=EffectKind.WRITE, target=rel, scope=min(len(content) / 1_000_000, 1)
                    ),
                ),
                rollback_available=True,
            )
        if op == "delete":
            if not path.exists():
                return ExecutionOutcome(
                    action_id=action.action_id, success=True, output={"already_absent": True}
                )
            backup = self.backup_root / f"{action.action_id}.bak"
            shutil.copy2(path, backup)
            path.unlink()
            return ExecutionOutcome(
                action_id=action.action_id,
                success=True,
                output={"backup": str(backup)},
                actual_effects=(Effect(kind=EffectKind.DELETE, target=rel, scope=0.4),),
                rollback_available=True,
            )
        raise AdapterError(f"unsupported filesystem operation: {op}")

    def rollback(self, action: ActionProposal, outcome: ExecutionOutcome) -> bool:
        rel = str(action.arguments.get("path", ""))
        path = self._path(rel)
        backup = self.backup_root / f"{action.action_id}.bak"
        if backup.exists():
            path.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(backup, path)
            return True
        if action.operation == "write" and path.exists():
            path.unlink()
            return True
        return False
