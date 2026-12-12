"""Read-only removal planning from the same receipts used during cleanup."""

from __future__ import annotations

from pathlib import Path

from .deployment import (
    DeploymentSpec,
    ObservedState,
    OperationPlan,
    OperationResult,
    resource_unchanged,
)


class RemovalPlanChanged(ValueError):
    """An ownership or inventory check invalidated the reviewed plan."""


def confirmation_required() -> OperationResult:
    return OperationResult(
        2,
        "Purge requires confirmation; use --yes or confirm the prompt.",
        details={
            "code": "purge_confirmation_required",
            "next_actions": ["xferry uninstall --purge --dry-run"],
        },
    )


def removal_blocked(
    spec: DeploymentSpec, message: str, *, retained: tuple[str, ...] = ()
) -> OperationResult:
    return OperationResult(
        1,
        message,
        details={
            "code": "uninstall_blocked",
            "retained": list(retained),
            "next_actions": [f"xferry doctor --instance {spec.instance_id}"],
        },
    )


def private_children(root: Path, files_dir: Path) -> tuple[list[Path], list[Path]]:
    """Separate removable state from a nested public share and independent links."""
    remove: list[Path] = []
    retain: list[Path] = []
    for child in sorted(root.iterdir()):
        # The native service bind-mounts an external share over the default
        # files directory. Uploads from before a remap still live underneath.
        if child.name == "files" or files_dir.is_relative_to(child) or child.is_symlink():
            retain.append(child)
        else:
            remove.append(child)
    return remove, retain


def removal_plan(
    spec: DeploymentSpec,
    manifest: Path,
    *,
    purge: bool,
    runtime: tuple[str, ...],
    private: tuple[str, ...] = (),
    retained: tuple[str, ...] = (),
) -> OperationPlan:
    """Classify paths without starting services, changing ACLs or creating locks."""
    removes = list(runtime)
    retains = [str(spec.files_dir), *retained]
    uncertain: list[str] = []
    (removes if purge else retains).extend((str(manifest), *private))
    conditional = uncertain if purge else retains
    conditional.extend(spec.ownership.accounts)
    conditional.extend(f"acl:{entry.get('path', 'unknown')}" for entry in spec.ownership.acl)
    for resource in spec.ownership.resources:
        path = Path(resource.path)
        if resource.path in runtime or not (path.exists() or path.is_symlink()):
            continue
        if not purge or not resource_unchanged(resource):
            retains.append(resource.path)
        elif resource.kind == "tree":
            children, preserved = private_children(path, spec.files_dir)
            if preserved:
                retains.extend((resource.path, *map(str, preserved)))
                removes.extend(map(str, children))
            else:
                removes.append(resource.path)
        elif resource.kind in {"file", "secret"}:
            removes.append(resource.path)
        else:
            # The bundle directory is removed only if empty after cleanup.
            uncertain.append(resource.path)
    return OperationPlan(
        action="purge" if purge else "uninstall",
        instance_id=spec.instance_id,
        steps=("Recheck ownership before removal.",),
        removes=tuple(dict.fromkeys(removes)),
        retains=tuple(dict.fromkeys(retains)),
        uncertain=tuple(dict.fromkeys(uncertain)),
    )


def removal_preview(plan: OperationPlan, state: ObservedState) -> OperationResult:
    return OperationResult(
        0,
        "Removal preview. No changes made.",
        details={"code": f"{plan.action}_dry_run", "dry_run": True, "next_actions": []},
        plan=plan,
        state=state,
    )


def check_reviewed_plan(current: OperationPlan, reviewed: OperationPlan) -> None:
    if current != reviewed:
        raise RemovalPlanChanged
