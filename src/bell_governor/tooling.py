from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, ConfigDict, Field

from .canonical import sha256_digest
from .exceptions import PolicyError
from .models import EffectKind, Reversibility


class OperationManifest(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)
    effects: tuple[EffectKind, ...] = ()
    default_reversibility: Reversibility
    externally_consequential: bool = False
    handles_secrets: bool = False
    supports_dry_run: bool = False
    max_scope: float = Field(default=1.0, ge=0, le=1)
    notes: str = ""


class ToolManifest(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)
    name: str
    version: str
    operations: dict[str, OperationManifest]
    deny_unknown_operations: bool = True


class ToolRegistry:
    def __init__(self, manifests: dict[str, ToolManifest]):
        self._manifests = dict(manifests)
        self.digest = sha256_digest(
            {k: v.model_dump(mode="json") for k, v in sorted(manifests.items())}
        )

    @classmethod
    def from_yaml_dir(cls, path: str | Path) -> ToolRegistry:
        manifests: dict[str, ToolManifest] = {}
        for file in sorted(Path(path).glob("*.yaml")):
            raw = yaml.safe_load(file.read_text(encoding="utf-8"))
            manifest = ToolManifest.model_validate(raw)
            if manifest.name in manifests:
                raise PolicyError(f"duplicate tool manifest: {manifest.name}")
            manifests[manifest.name] = manifest
        if not manifests:
            raise PolicyError("no tool manifests loaded")
        return cls(manifests)

    def get(self, tool: str, operation: str) -> tuple[ToolManifest, OperationManifest] | None:
        manifest = self._manifests.get(tool)
        if manifest is None:
            return None
        op = manifest.operations.get(operation)
        if op is None:
            return None
        return manifest, op

    def as_dict(self) -> dict[str, Any]:
        return {k: v.model_dump(mode="json") for k, v in self._manifests.items()}
