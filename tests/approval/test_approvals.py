import asyncio
from framework.approval.models import ApprovalRequest, ApprovalStatus
from framework.approval.storage import ApprovalStorage
from framework.approval.queue import ApprovalQueue
from framework.approval.policy import ApprovalPolicy
from framework.approval.manager import ApprovalManager
from framework.events.bus import EventBus

class MockStateManager:
    def __init__(self):
        self.storage = {}
    def read(self, filename): return self.storage.get(filename, [])
    def write(self, filename, data, role=None, reason=None): self.storage[filename] = data

def test_approval_lifecycle():
    sm = MockStateManager()
    bus = EventBus.get_instance()
    storage = ApprovalStorage(sm)
    queue = ApprovalQueue(storage)
    policy = ApprovalPolicy()
    manager = ApprovalManager(bus, storage, queue, policy)
    
    # 1. Request approval
    app_id = manager.request_approval("Dangerous Action", target_id="t1")
    
    # Check if it's in storage and queue
    assert storage.get_request(app_id) is not None
    assert len(queue.pop_pending()) == 1
    
    # 2. Approve
    asyncio.run(manager.process_decision(app_id, ApprovalStatus.APPROVED, "Admin"))
    
    req = storage.get_request(app_id)
    assert req.status == ApprovalStatus.APPROVED
    assert req.approver == "Admin"

def test_approval_expiration():
    policy = ApprovalPolicy(default_expiry_hours=-1) # Force expire
    req = ApprovalRequest(approval_id="1", reason="test")
    req.expires_at = policy.calculate_expiry(req)
    
    assert policy.should_auto_expire(req) is True
