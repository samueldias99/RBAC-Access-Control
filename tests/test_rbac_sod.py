"""Testes unitários para o motor RBAC hierárquico e auditor de SoD."""

from __future__ import annotations

import json
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from src.main import main as cli_main
from src.rbac_engine import RBACEngine
from src.sod_validator import SoDValidator


def test_direct_permission_allow() -> None:
    """Usuário conforme com papel Finance_Analyst deve poder criar pagamento."""
    engine = RBACEngine()
    decision = engine.check_access("usr-1001", "finance", "create_payment")

    assert decision.decision == "ALLOW"
    assert decision.granting_role == "Finance_Analyst"
    assert decision.blocked_by_sod is False
    assert decision.permission == "finance:create_payment"


def test_hierarchical_role_inheritance_multilevel() -> None:
    """SOC_Analyst_N2 deve herdar permissões de SOC_Analyst_N1 e Employee_Base."""
    engine = RBACEngine()

    effective_roles = engine.get_effective_roles("usr-1003")
    assert effective_roles == ["SOC_Analyst_N2", "SOC_Analyst_N1", "Employee_Base"]

    siem_decision = engine.check_access("usr-1003", "soc", "read_siem")
    assert siem_decision.decision == "ALLOW"
    assert siem_decision.granting_role == "SOC_Analyst_N1"

    base_decision = engine.check_access("usr-1003", "portal", "read_profile")
    assert base_decision.decision == "ALLOW"
    assert base_decision.granting_role == "Employee_Base"

    n2_decision = engine.check_access("usr-1003", "soc", "isolate_host")
    assert n2_decision.decision == "ALLOW"
    assert n2_decision.granting_role == "SOC_Analyst_N2"


def test_insufficient_privilege_deny() -> None:
    """Analista financeiro não pode aprovar pagamentos sem o papel Finance_Approver."""
    engine = RBACEngine()
    decision = engine.check_access("usr-1001", "finance", "approve_payment")

    assert decision.decision == "DENY"
    assert decision.granting_role is None
    assert decision.blocked_by_sod is False


def test_unknown_and_terminated_users_denied() -> None:
    """Identidades desconhecidas ou desligadas devem ser bloqueadas (Zero Trust)."""
    engine = RBACEngine()

    unknown = engine.check_access("usr-9999", "portal", "read_profile")
    assert unknown.decision == "DENY"

    terminated = engine.check_access("usr-1006", "infra", "deploy_prod")
    assert terminated.decision == "DENY"
    assert "terminated" in terminated.reason


def test_circular_inheritance_does_not_loop() -> None:
    """Herança cíclica entre papéis deve terminar sem RecursionError ou loop infinito."""
    roles = {
        "Role_A": {"inherits_from": ["Role_B"], "permissions": ["res:read"]},
        "Role_B": {"inherits_from": ["Role_A"], "permissions": ["res:write"]},
    }
    users = [
        {"user_id": "u-cycle", "username": "cycle", "status": "active", "roles": ["Role_A"]}
    ]
    engine = RBACEngine.from_dicts(roles=roles, sod_rules=[], users=users)

    effective = engine.get_effective_roles("u-cycle")
    assert set(effective) == {"Role_A", "Role_B"}
    assert engine.check_access("u-cycle", "res", "write").decision == "ALLOW"


def test_critical_sod_violation_triggers_failsafe_deny() -> None:
    """Usuários com violação crítica de SoD têm até permissões nominais bloqueadas."""
    engine = RBACEngine()

    # Gustavo (usr-1007): Finance_Analyst + Finance_Approver -> SOD-001 (CRITICAL)
    dec_fin = engine.check_access("usr-1007", "finance", "create_payment")
    assert dec_fin.decision == "DENY"
    assert dec_fin.blocked_by_sod is True
    assert "SOD-001" in dec_fin.sod_violations

    # Helena (usr-1008): IAM_Admin + Internal_Auditor -> SOD-002 (CRITICAL)
    dec_iam = engine.check_access("usr-1008", "iam", "provision_user")
    assert dec_iam.decision == "DENY"
    assert dec_iam.blocked_by_sod is True
    assert "SOD-002" in dec_iam.sod_violations


def test_sod_validator_detects_violations_and_privilege_creep() -> None:
    """Auditor deve distinguir conformes, violações SoD, Leaver órfão e Privilege Creep."""
    validator = SoDValidator()
    report = validator.run_audit()
    by_id = {r.user_id: r for r in report.results}

    assert report.total_users == 8
    assert report.compliant_users == 4
    assert report.non_compliant_users == 4

    for compliant_id in ("usr-1001", "usr-1002", "usr-1003", "usr-1004"):
        assert by_id[compliant_id].compliant is True

    # Privilege Creep (mudança IT -> Finance + revisão vencida)
    creep_types = {f.finding_type for f in by_id["usr-1005"].privilege_creep_findings}
    assert "CROSS_DEPARTMENT_ROLE_DRIFT" in creep_types
    assert "STALE_ACCESS_REVIEW" in creep_types

    # Conta desligada com papel residual
    leaver_types = {f.finding_type for f in by_id["usr-1006"].privilege_creep_findings}
    assert "ORPHAN_TERMINATED_ACCOUNT" in leaver_types

    # Violações propositais SoD
    assert [v.rule_id for v in by_id["usr-1007"].sod_violations] == ["SOD-001"]
    assert [v.rule_id for v in by_id["usr-1008"].sod_violations] == ["SOD-002"]


def test_sod_validator_detects_inherited_conflict() -> None:
    """Conflito SoD originado por herança (SOC_Analyst_N2 -> SOC_Analyst_N1 + IAM_Admin)."""
    roles_data = {
        "roles": {
            "Employee_Base": {"inherits_from": [], "permissions": []},
            "IT_Helpdesk": {"inherits_from": ["Employee_Base"], "permissions": []},
            "IAM_Admin": {"inherits_from": ["IT_Helpdesk"], "permissions": ["iam:provision_user"]},
            "SOC_Analyst_N1": {"inherits_from": ["Employee_Base"], "permissions": ["soc:read_siem"]},
            "SOC_Analyst_N2": {"inherits_from": ["SOC_Analyst_N1"], "permissions": ["soc:isolate_host"]},
        }
    }
    sod_data = {
        "rules": [
            {
                "rule_id": "SOD-004",
                "name": "SOC vs IAM",
                "conflicting_roles": ["SOC_Analyst_N1", "IAM_Admin"],
                "severity": "HIGH",
                "risk_description": "Conflito SOC/IAM",
                "compliance_ref": ["NIST AC-5"],
                "remediation": "Segregar papéis",
            }
        ]
    }
    users_data = {
        "metadata": {"reference_date": "2026-12-13", "access_review_max_age_days": 180},
        "users": [
            {
                "user_id": "usr-inh",
                "username": "inherited.conflict",
                "full_name": "Teste Herança",
                "department": "Security Operations",
                "status": "active",
                "last_access_review": "2026-12-01",
                "roles": ["SOC_Analyst_N2", "IAM_Admin"],
            }
        ],
    }

    validator = SoDValidator.from_dicts(roles_data, sod_data, users_data)
    report = validator.run_audit()
    violations = report.results[0].sod_violations

    assert len(violations) == 1
    assert violations[0].rule_id == "SOD-004"
    assert violations[0].inherited_conflict is True


def test_export_report_json_and_cli_modes(tmp_path: Path) -> None:
    """Valida exportação JSON e códigos de retorno dos comandos CLI."""
    export_file = tmp_path / "sod_audit.json"
    assert cli_main(["--audit", "--export-report", str(export_file)]) == 0
    assert export_file.exists()

    payload = json.loads(export_file.read_text(encoding="utf-8"))
    assert payload["summary"]["total_users"] == 8
    assert payload["summary"]["total_sod_violations"] == 2

    assert cli_main(["--simulate"]) == 0
    assert cli_main(["--check", "--user", "usr-1001", "--perm", "finance:create_payment"]) == 0
    assert cli_main(["--check", "--user", "usr-1001", "--perm", "finance:approve_payment"]) == 2
