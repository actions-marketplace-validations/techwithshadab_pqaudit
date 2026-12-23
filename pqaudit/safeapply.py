"""Write a fix, let the server test it, and put the old file back if the server refuses it.

For every file: check that the server accepts it as it is, save a copy, write the patch, run
the server's own test, and scan the file again. A patch the server refuses is taken back
and the next best recipe is tried, since what an old server refuses is usually the hybrid key
exchange and not the rest. A file only stays changed when the scan shows the change did its job.
Nothing is reloaded or restarted: that stays with the person who runs the server.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass
import os
from pathlib import Path
import re
from typing import Any

from .classify import Exposure
from .filescan import scan_path
from .inventory import DiscoveryItem
from .remediate import (
    RemediationPatch,
    Recipe,
    check_targets,
    copy_mode,
    encode_like,
    file_encoding,
    generate_config_patch,
    recipes_for,
)
from .servertest import ConfigTest, TestRun, config_test, program_for, server_name, software_version


CONFIRMED = "confirmed"  # The server accepted it and the new scan shows the change.
UNTESTED = "applied_untested"  # The new scan shows the change; no server was there to ask.
PARTIAL = "partly_applied"  # The server refused the hybrid key exchange and took the rest.
ROLLED_BACK = "rolled_back"  # The old file is back.
LEFT_ALONE = "left_alone"  # Nothing was written.

# The file is better than it was and nothing is waiting for a person.
_DONE = frozenset({CONFIRMED, UNTESTED})


@dataclass(frozen=True)
class FixResult:
    """What happened to one file."""

    path: str
    config_type: str
    status: str
    detail: str
    changes: tuple[str, ...] = ()
    fixed: tuple[str, ...] = ()
    test_command: str | None = None
    server_message: str | None = None
    software: str | None = None
    backup: str | None = None

    @property
    def done(self) -> bool:
        return self.status in _DONE

    def to_dict(self) -> dict[str, Any]:
        return {
            "path": self.path,
            "config_type": self.config_type,
            "status": self.status,
            "detail": self.detail,
            "changes": list(self.changes),
            "fixed": list(self.fixed),
            "test_command": self.test_command,
            "server_message": self.server_message,
            "software": self.software,
            "backup": self.backup,
        }


def _scan(path: Path) -> list[DiscoveryItem]:
    return list(scan_path(path, include_code=False))


def _broken(items: Iterable[DiscoveryItem]) -> set[str]:
    """The findings a patch is there to remove: broken today, or a SHA-1 or MD5 MAC."""
    return {
        f"{item.finding.primitive}: {item.detail}"
        for item in items
        if item.finding.exposure is Exposure.CLASSICALLY_BROKEN or item.primitive in ("hmac-sha-1", "hmac-md5")
    }


def _scan_objection(patch: RemediationPatch, recipe: Recipe, before: set[str], items: list[DiscoveryItem]) -> str | None:
    """Say what the new scan still finds, or return None when the patch did what it says."""
    after = _broken(items)
    if after - before:
        return f"the new scan reports something it did not report before: {sorted(after - before)[0]}"
    if generate_config_patch(patch.patched_text, patch.path, config_type=patch.config_type, recipe=recipe):
        return "the new scan still finds something to fix"
    return None


def _backup_name(path: Path) -> Path:
    """Choose where the old file goes, without covering an earlier copy that differs.

    Debian's nginx loads every file in sites-enabled whatever its name, so a copy there gets a
    leading dot, which keeps it out.
    """
    base = f".{path.name}" if path.parent.name == "sites-enabled" else path.name
    current = path.read_bytes()
    number = 0
    while True:
        candidate = path.with_name(f"{base}.bak" if number == 0 else f"{base}.{number}.bak")
        if not candidate.is_symlink() and (not candidate.exists() or candidate.read_bytes() == current):
            return candidate
        number += 1


def _apply_one(
    first: RemediationPatch, *, backup: bool, test: bool, any_folder: bool, require_test: bool, avoid: Path | None
) -> FixResult:
    path = Path(first.path)
    kind = first.config_type
    name = server_name(kind)

    def left_alone(detail: str, run: TestRun | None = None, software: str | None = None) -> FixResult:
        return FixResult(
            first.path, kind, LEFT_ALONE, detail, software=software,
            test_command=run.command if run else None, server_message=run.message if run else None,
        )

    if not os.access(path, os.W_OK):
        return left_alone("no permission to change this file")
    original = path.read_bytes()
    if path.read_text(encoding=file_encoding(path)) != first.original_text:
        return left_alone("the file changed after this patch was made. Make the patch again")
    before = _broken(_scan(path))

    check = (
        config_test(kind, path.resolve(), first.original_text, any_folder=any_folder, avoid=avoid)
        if test
        else ConfigTest(None, "tests were turned off with --no-test")
    )
    software: str | None = None
    if check.run is None:
        if require_test:
            return left_alone(f"not tested, so not changed: {check.reason}")
    else:
        baseline = check.run()
        if not baseline.answered:
            return left_alone(
                f"{name}'s own test could not run here, which says nothing about this file. Run pqaudit as "
                "the user who runs that test, or use --no-test",
                baseline,
            )
        if not baseline.passed:
            return left_alone(
                f"{name} does not accept this file as it is now, so its test could not tell a good fix "
                "from a bad one. Fix that first, or use --no-test",
                baseline,
            )

    saved: Path | None = None
    copied = False  # A copy from an earlier run is not ours to remove.
    refused: TestRun | None = None
    objection = ""
    for recipe in recipes_for(kind):
        patch = first if recipe is recipes_for(kind)[0] else generate_config_patch(
            first.original_text, first.path, config_type=kind, recipe=recipe
        )
        if patch is None:
            continue
        kept = False
        try:
            if backup and saved is None:
                saved = _backup_name(path)
                if not saved.exists():
                    copied = True
                    saved.touch(mode=0o600)
                    copy_mode(path, saved)
                    saved.write_bytes(original)
            path.write_bytes(encode_like(patch.patched_text, original, file_encoding(path)))
            run = check.run() if check.run else None
            if run is not None and not run.passed:
                # A problem pqaudit found itself says more than the server's words about another recipe.
                refused = run if refused is None or (run.why and not refused.why) else refused
                continue
            items = _scan(path)
            objection = _scan_objection(patch, recipe, before, items) or ""
            if objection:
                continue
            kept = True
            fixed = tuple(sorted(before - _broken(items)))
        finally:
            if not kept:
                path.write_bytes(original)
        status = CONFIRMED if run else UNTESTED
        detail = f"{name} accepts it and a new scan confirms the change" if run else (
            f"a new scan confirms the change, but {name} did not test it: {check.reason}"
        )
        if refused is not None:
            software = _version(kind, path, avoid)
            who = software or f"this {name}"
            if recipe.ssh_kex and kind == "openssh" and not refused.why:
                detail = f"{who} does not know ML-KEM, which needs {first.needs}, so it got {recipe.label}"
            else:
                status = PARTIAL
                reason = refused.why or f"{who} refuses it, and it needs {first.needs}"
                detail = f"hybrid key exchange was left out: {reason}. The rest is in place"
        elif run is not None:
            software = _version(kind, path, avoid)
            missing = _no_hybrid_yet(kind, patch.patched_text, software or "")
            if missing:
                status = PARTIAL
                detail = f"the change is in place, but the server still has no hybrid key exchange: {missing}"
        return FixResult(
            first.path, kind, status, detail, patch.changes, fixed,
            run.command if run else None, refused.message if refused else None, software,
            str(saved) if saved else None,
        )

    if saved is not None and copied:
        saved.unlink(missing_ok=True)  # The file is as it was, so the copy has no use.
    software = _version(kind, path, avoid)
    if refused is None:
        detail = f"{objection}, so the old file is back"
    elif refused.why:
        detail = f"the old file is back: {refused.why}"
    else:
        detail = f"{name} refuses the change, so the old file is back"
        if first.needs:
            detail += f". This is {software or 'an unknown version'}, and hybrid ML-KEM needs {first.needs}"
    return FixResult(
        first.path, kind, ROLLED_BACK, detail, first.changes, (),
        refused.command if refused else None, refused.message if refused else None, software,
    )


def _no_hybrid_yet(kind: str, text: str, software: str) -> str:
    """Say why a server that took every change still agrees on a classical group, or return nothing.

    PostgreSQL before 18 has no setting for it, and Caddy before 2.10 no hybrid group to offer.
    Neither refuses anything, so nothing else would tell.
    """
    found = re.search(r" (\d+)(?:\.(\d+))?", software)
    version = (int(found[1]), int(found[2] or 0)) if found else None
    if kind == "postgresql" and "mlkem" not in text.lower():
        if version and version >= (18, 0):
            return "list X25519MLKEM768 first in ssl_groups"
        return f"ssl_groups came with PostgreSQL 18, and this is {software or 'an unknown version'}"
    if kind == "caddy" and "mlkem" not in text.lower() and version and version < (2, 10):
        return f"it came with Caddy 2.10, and this is {software}"
    return ""


def _version(kind: str, path: Path, avoid: Path | None) -> str | None:
    program = program_for(kind, path, avoid)
    return software_version(kind, program) or None if program else None


def apply_safely(
    patches: Iterable[RemediationPatch],
    *,
    root: str | Path,
    backup: bool = True,
    test: bool = True,
    any_folder: bool = False,
    require_test: bool = False,
) -> tuple[FixResult, ...]:
    """Apply patches one file at a time, keeping only the ones that hold.

    Args:
        patches: What `generate_remediation_patches` returned.
        root: The file or folder being fixed. Nothing outside it is written.
        backup: Keep a `.bak` copy of every file that stays changed.
        test: Run the server's own config test before and after.
        any_folder: Test files outside the server's own config folder too. A config can load
            code, so this is only for files you trust.
        require_test: Leave a file alone when it cannot be tested.

    Raises:
        ValueError: If a patch would write through a symlink or outside root. Nothing is written.
    """
    chosen = list(patches)
    folder = check_targets(chosen, root)
    return tuple(
        _apply_one(patch, backup=backup, test=test, any_folder=any_folder, require_test=require_test, avoid=folder)
        for patch in chosen
    )
