"""CLI corporativa de RBAC & Governança SoD (PEP Simulator & IGA Audit Runner).

Exemplos de uso:
    python3 -m src.main --audit
    python3 -m src.main --audit --export-report reports/sod_audit.json
    python3 -m src.main --simulate
    python3 -m src.main --check --user usr-1001 --perm finance:create_payment
"""

from __future__ import annotations

import argparse
import json
from dataclasses import dataclass
from typing import Sequence

from src.rbac_engine import AccessDecision, RBACEngine
from src.sod_validator import SoDValidator


@dataclass(frozen=True)
class SimulatedRequest:
    """Caso de teste para simulação de requisições PEP -> PDP."""

    scenario: str
    user_id: str
    resource: str
    action: str


SIMULATION_SCENARIOS: tuple[SimulatedRequest, ...] = (
    SimulatedRequest(
        scenario="Acesso legítimo direto (Analista Financeiro cria pagamento)",
        user_id="usr-1001",
        resource="finance",
        action="create_payment",
    ),
    SimulatedRequest(
        scenario="Acesso legítimo por herança (SOC N2 lê SIEM herdado de SOC N1)",
        user_id="usr-1003",
        resource="soc",
        action="read_siem",
    ),
    SimulatedRequest(
        scenario="Acesso legítimo direto N2 (SOC N2 isola host comprometido)",
        user_id="usr-1003",
        resource="soc",
        action="isolate_host",
    ),
    SimulatedRequest(
        scenario="Tentativa não autorizada (Analista tenta aprovar próprio pagamento)",
        user_id="usr-1001",
        resource="finance",
        action="approve_payment",
    ),
    SimulatedRequest(
        scenario="Tentativa de escalação lateral (Auditor tenta provisionar usuário IAM)",
        user_id="usr-1004",
        resource="iam",
        action="provision_user",
    ),
    SimulatedRequest(
        scenario="Bloqueio Zero Trust - Conta desligada com papel residual (Leaver)",
        user_id="usr-1006",
        resource="infra",
        action="deploy_prod",
    ),
    SimulatedRequest(
        scenario="Bloqueio Fail-Safe SoD (SOD-001: Finance_Analyst + Finance_Approver)",
        user_id="usr-1007",
        resource="finance",
        action="approve_payment",
    ),
    SimulatedRequest(
        scenario="Bloqueio Fail-Safe SoD (SOD-002: IAM_Admin + Internal_Auditor)",
        user_id="usr-1008",
        resource="iam",
        action="provision_user",
    ),
)


def format_siem_event(decision: AccessDecision, scenario: str | None = None) -> str:
    """Serializa uma decisão de acesso no formato estruturado de log SIEM/IAM."""
    event = {
        "event_type": "iam.access.decision",
        "timestamp": decision.timestamp,
        "severity": "HIGH" if decision.blocked_by_sod else (
            "WARN" if decision.decision == "DENY" else "INFO"
        ),
        "scenario": scenario,
        "actor": {
            "user_id": decision.user_id,
            "username": decision.username,
            "effective_roles": list(decision.effective_roles),
        },
        "target_permission": decision.permission,
        "decision": decision.decision,
        "granting_role": decision.granting_role,
        "blocked_by_sod": decision.blocked_by_sod,
        "sod_violations": list(decision.sod_violations),
        "reason": decision.reason,
    }
    return json.dumps(event, ensure_ascii=False)


def run_audit_command(export_path: str | None = None) -> int:
    """Executa auditoria completa de SoD e exibe o relatório no terminal."""
    validator = SoDValidator()
    report = validator.run_audit()
    print(validator.format_terminal_report(report))

    if export_path:
        saved_path = validator.export_report(report, export_path)
        print(f"\n[+] Relatório de conformidade exportado para: {saved_path}")

    return 0


def run_simulation_command() -> int:
    """Simula bateria de requisições de acesso imprimindo logs SIEM estruturados."""
    engine = RBACEngine()
    print("=" * 78)
    print("SIMULAÇÃO DE REQUISIÇÕES PEP -> PDP (LOGS ESTRUTURADOS SIEM / IAM)")
    print("=" * 78)

    allow_count = 0
    deny_count = 0
    sod_block_count = 0

    for item in SIMULATION_SCENARIOS:
        decision = engine.check_access(item.user_id, item.resource, item.action)
        if decision.decision == "ALLOW":
            allow_count += 1
        else:
            deny_count += 1
        if decision.blocked_by_sod:
            sod_block_count += 1
        print(format_siem_event(decision, scenario=item.scenario))

    print("-" * 78)
    print(
        f"Resumo da Simulação: {len(SIMULATION_SCENARIOS)} requisições | "
        f"ALLOW: {allow_count} | DENY: {deny_count} | Bloqueios SoD: {sod_block_count}"
    )
    print("=" * 78)
    return 0


def run_check_command(user_identifier: str, permission: str, parser: argparse.ArgumentParser) -> int:
    """Avalia pontualmente se um usuário possui uma permissão `recurso:acao`."""
    if ":" not in permission:
        parser.error("O parâmetro --perm deve seguir o formato 'recurso:acao' (ex.: finance:create_payment).")

    resource, action = permission.split(":", 1)
    if not resource or not action:
        parser.error("Recurso e ação não podem ser vazios em --perm 'recurso:acao'.")

    engine = RBACEngine()
    resolved_user_id = user_identifier
    if engine.get_user(user_identifier) is None:
        for user in engine.list_users():
            if user.get("username") == user_identifier:
                resolved_user_id = user["user_id"]
                break

    decision = engine.check_access(resolved_user_id, resource, action)
    print(json.dumps(decision.to_dict(), indent=2, ensure_ascii=False))
    return 0 if decision.decision == "ALLOW" else 2


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python3 -m src.main",
        description="Simulador Corporativo de RBAC Hierárquico e Auditoria de Segregação de Funções (SoD).",
    )
    mode_group = parser.add_mutually_exclusive_group(required=True)
    mode_group.add_argument(
        "--audit",
        action="store_true",
        help="Executa a auditoria completa de SoD e Privilege Creep em todo o diretório.",
    )
    mode_group.add_argument(
        "--simulate",
        action="store_true",
        help="Simula requisições de acesso legítimas, negadas e bloqueadas por SoD em logs SIEM.",
    )
    mode_group.add_argument(
        "--check",
        action="store_true",
        help="Consulta pontual de autorização (requer --user e --perm).",
    )

    parser.add_argument(
        "--user",
        metavar="ID_OR_USERNAME",
        help="Identificador do usuário (ex.: usr-1001 ou ana.mendes) para --check.",
    )
    parser.add_argument(
        "--perm",
        metavar="RECURSO:ACAO",
        help="Permissão alvo no formato recurso:acao (ex.: finance:create_payment) para --check.",
    )
    parser.add_argument(
        "--export-report",
        metavar="PATH",
        help="Exporta o resultado de --audit para um arquivo JSON.",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.audit:
        return run_audit_command(export_path=args.export_report)

    if args.simulate:
        return run_simulation_command()

    if args.check:
        if not args.user or not args.perm:
            parser.error("O modo --check exige os argumentos --user <id> e --perm <recurso:acao>.")
        return run_check_command(args.user, args.perm, parser)

    parser.print_help()
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
