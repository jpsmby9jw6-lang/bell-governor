import pytest

from bell_governor.memory import MemoryStore
from bell_governor.models import MemoryTier, TrustLevel


def test_working_memory_write_read():
    m = MemoryStore()
    rid = m.write(MemoryTier.WORKING, "s", {"x": 1}, "user", TrustLevel.HUMAN)
    assert m.read(MemoryTier.WORKING, "s")[0]["record_id"] == rid


def test_canonical_requires_human():
    m = MemoryStore()
    with pytest.raises(PermissionError):
        m.write(MemoryTier.CANONICAL, "s", {"x": 1}, "web", TrustLevel.EXTERNAL)


def test_policy_rejects_untrusted_even_with_human_flag():
    m = MemoryStore()
    with pytest.raises(PermissionError):
        m.write(MemoryTier.POLICY, "s", {"x": 1}, "web", TrustLevel.EXTERNAL, human_approved=True)


def test_policy_delete_requires_human():
    m = MemoryStore()
    rid = m.write(MemoryTier.POLICY, "s", {"x": 1}, "owner", TrustLevel.HUMAN, human_approved=True)
    with pytest.raises(PermissionError):
        m.delete(rid)
    m.delete(rid, human_approved=True)
    assert m.read(MemoryTier.POLICY, "s") == []
