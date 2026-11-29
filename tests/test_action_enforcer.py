# -*- coding: utf-8 -*-
import pytest
from src.core.action_enforcer import ActionEnforcer, DefenseActionType, ActionExecutionStatus

def test_generate_defensive_actions_from_iocs():
    enforcer = ActionEnforcer()
    iocs = {
        "ip": ["198.51.100.25"],
        "domain": ["c2-evil-payload.com"],
        "hash": ["44d88612fea8a8f36de82e1278abb02f" * 2], # sha256 64 chars
        "cve": ["CVE-2024-3400"]
    }
    
    actions = enforcer.plan_actions(report_id="test-rep-01", iocs=iocs, skill_id="skill_001")
    assert len(actions) >= 3
    
    types = [a.action_type for a in actions]
    assert DefenseActionType.NETWORK_FIREWALL_BLOCK in types
    assert DefenseActionType.DNS_SINKHOLE in types
    assert DefenseActionType.ENDPOINT_QUARANTINE in types
    
    for a in actions:
        assert a.status == ActionExecutionStatus.PLANNED
        assert a.rollback_command != ""
        assert a.target != ""

def test_execute_actions_in_sandbox_and_rollback():
    enforcer = ActionEnforcer()
    iocs = {
        "ip": ["203.0.113.88"],
        "domain": ["apt-command.xyz"],
        "hash": ["a" * 64],
        "cve": []
    }
    
    actions = enforcer.plan_actions(report_id="test-rep-02", iocs=iocs)
    assert len(actions) > 0
    
    # Execute in sandbox simulation mode
    results = enforcer.execute_all(actions, mode="sandbox")
    assert len(results) == len(actions)
    for r in results:
        assert r.status in (ActionExecutionStatus.SANDBOX_ENFORCED, ActionExecutionStatus.APPLIED)
        assert r.execution_log != ""
        assert r.audit_id.startswith("AUD-")
        assert r.applied_at is not None
        
    # Test rollback
    first_action_id = results[0].action_id
    rollback_res = enforcer.rollback_action(first_action_id)
    assert rollback_res is not None
    assert rollback_res.status == ActionExecutionStatus.ROLLED_BACK
    assert "reverted" in rollback_res.execution_log.lower()

def test_plan_actions_rejects_empty_iocs():
    enforcer = ActionEnforcer()
    actions = enforcer.plan_actions(report_id="test-rep-empty", iocs={})
    assert actions == []
