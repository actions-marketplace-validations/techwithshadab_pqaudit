"""Tests for the non-security confidence tier and Git object ID detection.

Two defects motivated these:

1. The risk engine keyed a 0 deduction on ``item.confidence == "non_security"``,
   but no scanner ever emitted that value; the AST scanner emitted ``"low"``.
   The documented behaviour only worked via a substring match on the human
   readable detail text, so rewording a message would have silently restored
   full deductions to every ``usedforsecurity=False`` call.

2. SHA-1 computed over a Git object header is the Git object ID format, not a
   security control, but it was scored as a security finding.
"""

from __future__ import annotations

import pqaudit
from pqaudit.astscan import scan_python_ast
from pqaudit.risk import Priority, UsageRole, build_remediation_plan

GIT_BLOB = '''
import hashlib

def git_blob_id(data: bytes) -> str:
    header = f"blob {len(data)}\\0".encode()
    return hashlib.sha1(header + data).hexdigest()
'''

REAL_SHA1 = '''
import hashlib

def sign_token(secret: bytes) -> str:
    return hashlib.sha1(secret).hexdigest()
'''

UFS_FALSE = '''
import hashlib

def cache_key(data: bytes) -> str:
    return hashlib.md5(data, usedforsecurity=False).hexdigest()
'''


def _scan(src: str):
    return scan_python_ast(src, location="x.py") or ()


def test_usedforsecurity_false_emits_non_security_tier():
    items = _scan(UFS_FALSE)
    assert items
    assert all(i.confidence == "non_security" for i in items)


def test_git_object_id_sha1_is_non_security():
    items = _scan(GIT_BLOB)
    assert items, "expected the SHA-1 call to still be discovered"
    assert all(i.confidence == "non_security" for i in items)
    assert any("Git" in i.detail for i in items)


def test_ordinary_sha1_is_still_a_high_confidence_finding():
    """The suppression must be evidence-based, never blanket."""
    items = _scan(REAL_SHA1)
    assert items
    assert all(i.confidence == "high" for i in items)


def test_non_security_confidence_alone_drives_zero_deduction():
    """The contract is the field, not the wording of the detail string."""
    item = pqaudit.make_discovery(
        source="code",
        location="x.py:1",
        primitive="sha-1",
        detail="no hint of the magic words in this text",
        confidence="non_security",
    )
    plan = build_remediation_plan([item], data_lifetime_years=10.0, quantum_horizon_years=10.0)
    entry = plan[0]
    assert entry.usage_role is UsageRole.NON_SECURITY
    assert entry.priority is Priority.OK


def test_git_blob_repo_does_not_lose_score_to_one_object_id():
    """End to end: a Git object ID must not drag a clean repo's score down."""
    git_items = _scan(GIT_BLOB)
    plan = build_remediation_plan(list(git_items), data_lifetime_years=10.0, quantum_horizon_years=10.0)
    assert all(e.priority is Priority.OK for e in plan)
