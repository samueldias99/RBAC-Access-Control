"""Auditor de Segregação de Funções (SoD) e detecção de Privilege Creep.

Varre o diretório corporativo de identidades contra a matriz de papéis e as regras
de combinações tóxicas (SoD), identificando violações diretas ou por herança,
contas desligadas com acessos residuais (Orphan/Leaver) e acúmulo indevido de
privilégios após movimentação interna (Privilege Creep).
"""

from __future__ import annotations

import argparse
import json
from dataclasses import asdict, dataclass, field
from datetime import date, datetime, timezone
from pathlib import Path
from typing import Any

from src.rbac_engine import DEFAULT_CONFIG_DIR, RBACEngine


@dataclass(frozen=True)
class SoDViolation:
    """Representa uma violação de Segregação de Funções detectada para um usuário."""

    rule_id: str
    rule_name: str
    severity: str
    conflicting_roles: list[str]
    risk_description: str
    compliance_ref: list[str]
    remediation: str
    inherited_conflict: bool = False


@dataclass(frozen=True)
class PrivilegeCreepFinding:
    """Representa um achado de acúmulo de privilégios ou falha de ciclo de vida."""

    finding_type: str
    severity: str
    details: str
    recommended_action: str


@dataclass
class UserAuditResult:
    """Resultado consolidado da auditoria de conformidade de um usuário."""

    user_id: str
    username: str
    full_name: str
    department: str
    status: str
    assigned_roles: list[str]
    effective_roles: list[str]
    sod_violations: list[SoDViolation] = field(default_factory=list)
    privilege_creep_findings: list[PrivilegeCreepFinding] = field(default_factory=list)

    @property
    def compliant(self) -> bool:
        """Usuário é conforme apenas se não possuir violações SoD nem achados de creep."""
        return not self.sod_violations and not self.privilege_creep_findings

    def to_dict(self) -> dict[str, Any]:
        return {
            "user_id": self.user_id,
            "username": self.username,
            "full_name": self.full_name,
            "department": self.department,
            "status": self.status,
            "compliant": self.compliant,
            "assigned_roles": self.assigned_roles,
            "effective_roles": self.effective_roles,
            "sod_violations": [asdict(v) for v in self.sod_violations],
            "privilege_creep_findings": [asdict(f) for f in self.privilege_creep_findings],
        }


@dataclass
class AuditReport:
    """Relatório consolidado da auditoria de conformidade IGA/SoD."""

    generated_at: str
    reference_date: str
    total_users: int
    compliant_users: int
    non_compliant_users: int
    total_sod_violations: int
    total_privilege_creep_findings: int
    results: list[UserAuditResult]

    def to_dict(self) -> dict[str, Any]:
        return {
            "generated_at": self.generated_at,
            "reference_date": self.reference_date,
            "summary": {
                "total_users": self.total_users,
                "compliant_users": self.compliant_users,
                "non_compliant_users": self.non_compliant_users,
                "total_sod_violations": self.total_sod_violations,
                "total_privilege_creep_findings": self.total_privilege_creep_findings,
            },
            "results": [r.to_dict() for r in self.results],
        }


class SoDValidator:
    """Auditor de conformidade SoD, contas órfãs e Privilege Creep."""

    def __init__(
        self,
        roles_matrix_path: str | Path | None = None,
        sod_rules_path: str | Path | None = None,
        users_directory_path: str | Path | None = None,
    ) -> None:
        roles_path = Path(roles_matrix_path or DEFAULT_CONFIG_DIR / "roles_matrix.json")
        sod_path = Path(sod_rules_path or DEFAULT_CONFIG_DIR / "sod_rules.json")
        users_path = Path(users_directory_path or DEFAULT_CONFIG_DIR / "users_directory.json")

        self._roles_data = self._load_json(roles_path)
        self._sod_data = self._load_json(sod_path)
        self._users_data = self._load_json(users_path)

        self._engine = RBACEngine.from_dicts(
            roles=self._roles_data.get("roles", {}),
            sod_rules=self._sod_data.get("rules", []),
            users=self._users_data.get("users", []),
        )

    @classmethod
    def from_dicts(
        cls,
        roles_data: dict[str, Any],
        sod_data: dict[str, Any],
        users_data: dict[str, Any],
    ) -> SoDValidator:
        """Constrói o validador em memória a partir de estruturas já carregadas."""
        instance = cls.__new__(cls)
        instance._roles_data = roles_data
        instance._sod_data = sod_data
        instance._users_data = users_data
        instance._engine = RBACEngine.from_dicts(
            roles=roles_data.get("roles", {}),
            sod_rules=sod_data.get("rules", []),
            users=users_data.get("users", []),
        )
        return instance

    @staticmethod
    def _load_json(path: Path) -> dict[str, Any]:
        with path.open("r", encoding="utf-8") as fh:
            return json.load(fh)

    def _get_reference_date(self) -> date:
        raw_ref = self._users_data.get("metadata", {}).get("reference_date")
        if raw_ref:
            return date.fromisoformat(raw_ref)
        return datetime.now(timezone.utc).date()

    def _detect_privilege_creep(self, user: dict[str, Any]) -> list[PrivilegeCreepFinding]:
        findings: list[PrivilegeCreepFinding] = []
        status = str(user.get("status", "active")).lower()
        assigned_roles: list[str] = list(user.get("roles", []))
        department = user.get("department", "")
        roles_catalog = self._roles_data.get("roles", {})

        # 1. Conta desligada/inativa que ainda retém papéis atribuídos (Leaver / Orphan)
        if status != "active" and assigned_roles:
            offboarded_at = user.get("offboarded_at", "data não informada")
            findings.append(
                PrivilegeCreepFinding(
                    finding_type="ORPHAN_TERMINATED_ACCOUNT",
                    severity="CRITICAL",
                    details=(
                        f"Conta com status '{status}' (desligamento: {offboarded_at}) ainda "
                        f"possui papéis ativos: {', '.join(assigned_roles)}."
                    ),
                    recommended_action="Revogar imediatamente todos os papéis e desabilitar credenciais no IdP.",
                )
            )
            return findings

        # 2. Mudança de área ou papel fora do escopo departamental (Privilege Creep)
        previous_dept = user.get("previous_department")
        mismatched_roles = []
        for role in assigned_roles:
            role_scope = roles_catalog.get(role, {}).get("department_scope", "Corporate")
            if role_scope != "Corporate" and department and department not in role_scope:
                mismatched_roles.append(f"{role} (escopo: {role_scope})")

        if previous_dept or mismatched_roles:
            reason_parts = []
            if previous_dept:
                reason_parts.append(
                    f"movimentação de '{previous_dept}' para '{department}'"
                )
            if mismatched_roles:
                reason_parts.append(
                    f"papéis desalinhados ao departamento atual: {', '.join(mismatched_roles)}"
                )
            findings.append(
                PrivilegeCreepFinding(
                    finding_type="CROSS_DEPARTMENT_ROLE_DRIFT",
                    severity="HIGH",
                    details=f"Privilege Creep detectado ({'; '.join(reason_parts)}).",
                    recommended_action=(
                        "Executar revisão extraordinária de acessos (Mover) e revogar papéis "
                        "residuais da área anterior."
                    ),
                )
            )

        # 3. Revisão de acesso expirada (> access_review_max_age_days)
        max_age_days = int(
            self._users_data.get("metadata", {}).get("access_review_max_age_days", 180)
        )
        last_review_str = user.get("last_access_review")
        if last_review_str:
            ref_date = self._get_reference_date()
            last_review = date.fromisoformat(last_review_str)
            age_days = (ref_date - last_review).days
            if age_days > max_age_days:
                findings.append(
                    PrivilegeCreepFinding(
                        finding_type="STALE_ACCESS_REVIEW",
                        severity="MEDIUM",
                        details=(
                            f"Última revisão periódica de acesso ocorreu há {age_days} dias "
                            f"({last_review_str}), acima do SLA de {max_age_days} dias."
                        ),
                        recommended_action="Incluir identidade na campanha imediata de Access Review.",
                    )
                )

        return findings

    def audit_user(self, user: dict[str, Any]) -> UserAuditResult:
        """Executa auditoria completa de SoD e Privilege Creep para um usuário."""
        user_id = user["user_id"]
        assigned_roles = list(user.get("roles", []))
        effective_roles = self._engine.get_effective_roles(user_id)
        raw_violations = self._engine.detect_active_sod_violations(user_id)

        assigned_set = set(assigned_roles)
        sod_violations = [
            SoDViolation(
                rule_id=rule["rule_id"],
                rule_name=rule.get("name", rule["rule_id"]),
                severity=rule.get("severity", "HIGH"),
                conflicting_roles=list(rule.get("conflicting_roles", [])),
                risk_description=rule.get("risk_description", ""),
                compliance_ref=list(rule.get("compliance_ref", [])),
                remediation=rule.get("remediation", ""),
                inherited_conflict=not set(rule.get("conflicting_roles", [])).issubset(
                    assigned_set
                ),
            )
            for rule in raw_violations
        ]

        creep_findings = self._detect_privilege_creep(user)

        return UserAuditResult(
            user_id=user_id,
            username=user.get("username", user_id),
            full_name=user.get("full_name", user_id),
            department=user.get("department", "N/A"),
            status=user.get("status", "unknown"),
            assigned_roles=assigned_roles,
            effective_roles=effective_roles,
            sod_violations=sod_violations,
            privilege_creep_findings=creep_findings,
        )

    def run_audit(self) -> AuditReport:
        """Executa a auditoria completa de todos os usuários do diretório."""
        users = self._users_data.get("users", [])
        results = [self.audit_user(u) for u in users]

        compliant_count = sum(1 for r in results if r.compliant)
        total_sod = sum(len(r.sod_violations) for r in results)
        total_creep = sum(len(r.privilege_creep_findings) for r in results)

        return AuditReport(
            generated_at=datetime.now(timezone.utc).isoformat(timespec="seconds"),
            reference_date=self._get_reference_date().isoformat(),
            total_users=len(results),
            compliant_users=compliant_count,
            non_compliant_users=len(results) - compliant_count,
            total_sod_violations=total_sod,
            total_privilege_creep_findings=total_creep,
            results=results,
        )

    @staticmethod
    def format_terminal_report(report: AuditReport) -> str:
        """Formata o relatório de conformidade para exibição legível no terminal."""
        lines: list[str] = [
            "=" * 78,
            "IGA COMPLIANCE & SEGREGATION OF DUTIES (SoD) AUDIT REPORT",
            f"Generated At (UTC): {report.generated_at} | Reference Date: {report.reference_date}",
            "=" * 78,
            (
                f"Resumo: {report.total_users} usuários avaliados | "
                f"Conformes: {report.compliant_users} | "
                f"Não Conformes: {report.non_compliant_users} | "
                f"Violações SoD: {report.total_sod_violations} | "
                f"Achados Privilege Creep/Leaver: {report.total_privilege_creep_findings}"
            ),
            "-" * 78,
        ]

        for res in report.results:
            badge = "[OK - COMPLIANT]" if res.compliant else "[ALERT - NON-COMPLIANT]"
            lines.append(
                f"{badge} {res.full_name} ({res.username} | {res.user_id}) "
                f"- Dept: {res.department} | Status: {res.status}"
            )
            lines.append(
                f"   Papéis Atribuídos: {', '.join(res.assigned_roles) or 'Nenhum'}"
            )
            lines.append(
                f"   Papéis Efetivos  : {', '.join(res.effective_roles) or 'Nenhum'}"
            )

            for v in res.sod_violations:
                origin = " (via herança)" if v.inherited_conflict else ""
                lines.append(
                    f"   [SoD {v.severity}] {v.rule_id} - {v.rule_name}{origin}: "
                    f"{' + '.join(v.conflicting_roles)}"
                )
                lines.append(f"      Risco      : {v.risk_description}")
                lines.append(f"      Compliance : {', '.join(v.compliance_ref)}")
                lines.append(f"      Remediação : {v.remediation}")

            for f in res.privilege_creep_findings:
                lines.append(
                    f"   [IGA {f.severity}] {f.finding_type}: {f.details}"
                )
                lines.append(f"      Ação Rec.  : {f.recommended_action}")

            lines.append("-" * 78)

        return "\n".join(lines)

    @staticmethod
    def export_report(report: AuditReport, output_path: str | Path) -> Path:
        """Exporta o relatório de auditoria para arquivo JSON estruturado."""
        target = Path(output_path)
        target.parent.mkdir(parents=True, exist_ok=True)
        with target.open("w", encoding="utf-8") as fh:
            json.dump(report.to_dict(), fh, indent=2, ensure_ascii=False)
        return target


def _build_cli() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Auditor independente de Segregação de Funções (SoD) e Privilege Creep."
    )
    parser.add_argument(
        "--export-report",
        metavar="PATH",
        help="Caminho do arquivo JSON para exportar o relatório completo de auditoria.",
    )
    return parser


def main() -> int:
    args = _build_cli().parse_args()
    validator = SoDValidator()
    report = validator.run_audit()
    print(validator.format_terminal_report(report))
    if args.export_report:
        exported = validator.export_report(report, args.export_report)
        print(f"\nRelatório JSON exportado em: {exported}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
