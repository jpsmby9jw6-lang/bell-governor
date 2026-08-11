from pathlib import Path

from bell_governor.eventlog import HashChainEventLog
from bell_governor.recovery import ExecutionJournal


def test_log_chain_valid(tmp_path: Path):
    log = HashChainEventLog(tmp_path / "e.db")
    log.append("a", {"x": 1})
    log.append("b", {"y": 2})
    assert log.verify() == (True, 2)


def test_log_tamper_detected(tmp_path: Path):
    p = tmp_path / "e.db"
    log = HashChainEventLog(p)
    log.append("a", {"x": 1})
    log.db.execute("UPDATE events SET payload='{}' WHERE seq=1")
    log.db.commit()
    assert log.verify()[0] is False


def test_idempotency_journal():
    j = ExecutionJournal()
    assert j.begin("k", "a")
    assert not j.begin("k", "b")
    j.mark("k", "COMPLETED")
    assert j.get("k")[0] == "COMPLETED"


def test_incomplete_recovery_list():
    j = ExecutionJournal()
    j.begin("k", "a")
    assert j.incomplete() == [("k", "a", "STARTED")]
