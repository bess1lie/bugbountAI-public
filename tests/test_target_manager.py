from __future__ import annotations
from pathlib import Path
import tempfile

import unittest
from framework.state_manager.manager import StateManager
from framework.target_manager.models import Target, TargetState
from framework.target_manager.manager import TargetManager, TargetManagerError


class TestTargetManager(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory(prefix="target_manager_test_")
        self.addCleanup(self._tmp.cleanup)
        base = Path(self._tmp.name)
        self.state_manager = StateManager(
            state_dir=str(base / "state_manager"),
            audit_log=str(base / "logs" / "audit_log"),
        )
        self.manager = TargetManager(self.state_manager)
        self.state_manager.state_dir.mkdir(parents=True, exist_ok=True)

    def test_add_target(self):
        target = Target(
            target_id="t1",
            domain="example.com",
            base_url="https://example.com",
            program="bugbounty",
            scope="example.com"
        )
        self.manager.add_target(target)
        
        retrieved = self.manager.get_target("t1")
        self.assertIsNotNone(retrieved)
        self.assertEqual(retrieved.domain, "example.com")

    def test_add_duplicate_target(self):
        target = Target(
            target_id="t1",
            domain="example.com",
            base_url="https://example.com",
            program="bugbounty",
            scope="example.com"
        )
        self.manager.add_target(target)
        
        with self.assertRaises(TargetManagerError):
            self.manager.add_target(target)

    def test_enqueue_and_dequeue(self):
        target = Target(
            target_id="t1",
            domain="example.com",
            base_url="https://example.com",
            program="bugbounty",
            scope="example.com"
        )
        self.manager.add_target(target)
        self.manager.enqueue_by_id("t1")
        self.manager.mark_scanning("t1")
        self.assertEqual(self.manager.get_target("t1").status, TargetState.SCANNING)
        self.assertIsNotNone(self.manager.current_target)
        self.assertEqual(self.manager.current_target.target_id, "t1")

    def test_complete_target(self):
        target = Target(
            target_id="t1",
            domain="example.com",
            base_url="https://example.com",
            program="bugbounty",
            scope="example.com"
        )
        self.manager.add_target(target)
        self.manager.enqueue_by_id("t1")
        self.manager.complete_target("t1")
        
        retrieved = self.manager.get_target("t1")
        self.assertEqual(retrieved.status, TargetState.COMPLETED)

    def test_fail_target(self):
        target = Target(
            target_id="t1",
            domain="example.com",
            base_url="https://example.com",
            program="bugbounty",
            scope="example.com"
        )
        self.manager.add_target(target)
        self.manager.enqueue_by_id("t1")
        for _ in range(3):
            target = self.manager.get_target("t1")
            self.manager.handle_failure(target, "connection timeout")
        
        retrieved = self.manager.get_target("t1")
        self.assertEqual(retrieved.status, TargetState.FAILED)
    def test_pause_and_resume(self):
        target = Target(
            target_id="t1",
            domain="example.com",
            base_url="https://example.com",
            program="bugbounty",
            scope="example.com"
        )
        self.manager.add_target(target)
        self.manager.pause_target("t1")
        
        retrieved = self.manager.get_target("t1")
        self.assertEqual(retrieved.status, TargetState.PAUSED)
        
        self.manager.resume_target("t1")
        retrieved = self.manager.get_target("t1")
        self.assertEqual(retrieved.status, TargetState.QUEUED)

    def test_priority_queueing(self):
        t1 = Target("t1", "a.com", "https://a.com", "p", "s", priority=1.0)
        t2 = Target("t2", "b.com", "https://b.com", "p", "s", priority=10.0)
        
        self.manager.add_target(t1)
        self.manager.add_target(t2)
        
        self.manager.enqueue_by_id("t1")
        self.manager.enqueue_by_id("t2")
        
        self.manager.mark_scanning("t2")
        # current_target should return the SCANNING one
        self.assertEqual(self.manager.current_target.target_id, "t2")
        self.assertEqual(self.manager.current_target.priority, 10.0)

if __name__ == "__main__":
    unittest.main()