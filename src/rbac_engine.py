"""Motor de decisão de acesso RBAC (Policy Decision Point - PDP).

Implementa resolução hierárquica de papéis (NIST RBAC Nível 2) com proteção
contra ciclos de herança e bloqueio automático Fail-Safe / Zero Trust quando
há violação crítica de Segregação de Funções (SoD) ativa.
"""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Literal

DEFAULT_CONFIG_DIR = Path(__file__).resolve().parent.parent / "config"

DecisionType = Literal["ALLOW", "DENY"]


@dataclass(frozen=True)
class AccessDecision:
    """Resultado estruturado de uma avaliação de acesso pelo PDP."""

    user_id: str
    username: str
    resource: str
    action: str
    permission: str
    decision: DecisionType
    reason: str
    granting_role: str | None = None
    effective_roles: tuple[str, ...] = field(default_factory=tuple)
    blocked_by_sod: bool = False
    sod_violations: tuple[str, ...] = field(default_factory=tuple)
    timestamp: str = field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat(timespec="seconds")
    )

    def to_dict(self) -> dict[str, Any]:
        """Converte a decisão para dicionário serializável em JSON/SIEM."""
        payload = asdict(self)
        payload["effective_roles"] = list(self.effective_roles)
        payload["sod_violations"] = list(self.sod_violations)
        return payload


class RBACEngine:
    """Policy Decision Point (PDP) com suporte a herança de papéis e Fail-Safe SoD."""

    def __init__(
        self,
        roles_matrix_path: str | Path | None = None,
        sod_rules_path: str | Path | None = None,
        users_directory_path: str | Path | None = None,
    ) -> None:
        roles_path = Path(roles_matrix_path or DEFAULT_CONFIG_DIR / "roles_matrix.json")
        sod_path = Path(sod_rules_path or DEFAULT_CONFIG_DIR / "sod_rules.json")
        users_path = Path(users_directory_path or DEFAULT_CONFIG_DIR / "users_directory.json")

        self._roles: dict[str, dict[str, Any]] = self._load_json(roles_path).get("roles", {})
        self._sod_rules: list[dict[str, Any]] = self._load_json(sod_path).get("rules", [])
        users_list: list[dict[str, Any]] = self._load_json(users_path).get("users", [])
        self._users: dict[str, dict[str, Any]] = {
            u["user_id"]: u for u in users_list if "user_id" in u
        }

    @classmethod
    def from_dicts(
        cls,
        roles: dict[str, dict[str, Any]],
        sod_rules: list[dict[str, Any]],
        users: list[dict[str, Any]],
    ) -> RBACEngine:
        """Constrói uma instância em memória a partir de dicionários (útil para testes)."""
        instance = cls.__new__(cls)
        instance._roles = dict(roles)
        instance._sod_rules = list(sod_rules)
        instance._users = {u["user_id"]: u for u in users if "user_id" in u}
        return instance

    @staticmethod
    def _load_json(path: Path) -> dict[str, Any]:
        with path.open("r", encoding="utf-8") as fh:
            return json.load(fh)

    def get_user(self, user_id: str) -> dict[str, Any] | None:
        """Retorna os metadados de um usuário pelo identificador."""
        return self._users.get(user_id)

    def list_users(self) -> list[dict[str, Any]]:
        """Retorna todos os usuários carregados no diretório."""
        return list(self._users.values())

    def resolve_role_hierarchy(self, role_name: str) -> list[str]:
        """Resolve recursivamente o papel e todos os papéis herdados sem loops infinitos.

        Retorna uma lista ordenada preservando o percurso BFS (papel mais específico
        primeiro, seguido por seus ancestrais), ignorando papéis inexistentes ou ciclos.
        """
        if role_name not in self._roles:
            return []

        resolved: list[str] = []
        visited: set[str] = set()
        queue: list[str] = [role_name]

        while queue:
            current = queue.pop(0)
            if current in visited or current not in self._roles:
                continue
            visited.add(current)
            resolved.append(current)

            parents = self._roles[current].get("inherits_from", [])
            for parent in parents:
                if parent not in visited:
                    queue.append(parent)

        return resolved

    def get_effective_roles(self, user_id: str) -> list[str]:
        """Retorna todos os papéis efetivos do usuário (diretos + herdados), sem duplicatas."""
        user = self._users.get(user_id)
        if not user:
            return []

        effective: list[str] = []
        seen: set[str] = set()
        for assigned_role in user.get("roles", []):
            for role in self.resolve_role_hierarchy(assigned_role):
                if role not in seen:
                    seen.add(role)
                    effective.append(role)
        return effective

    def get_effective_permissions(self, user_id: str) -> dict[str, str]:
        """Mapeia cada permissão efetiva (`recurso:acao`) ao papel que a concede."""
        permissions_map: dict[str, str] = {}
        for role in self.get_effective_roles(user_id):
            role_def = self._roles.get(role, {})
            for perm in role_def.get("permissions", []):
                # Mantém o primeiro papel na ordem de resolução (mais específico / direto)
                permissions_map.setdefault(perm, role)
        return permissions_map

    def detect_active_sod_violations(self, user_id: str) -> list[dict[str, Any]]:
        """Identifica regras de SoD violadas pelos papéis efetivos do usuário."""
        effective_set = set(self.get_effective_roles(user_id))
        if not effective_set:
            return []

        violations: list[dict[str, Any]] = []
        for rule in self._sod_rules:
            conflicting = set(rule.get("conflicting_roles", []))
            if conflicting and conflicting.issubset(effective_set):
                violations.append(rule)
        return violations

    def check_access(self, user_id: str, resource: str, action: str) -> AccessDecision:
        """Avalia uma requisição de acesso segundo Zero Trust, SoD Fail-Safe e RBAC."""
        permission = f"{resource}:{action}"
        user = self._users.get(user_id)

        if user is None:
            return AccessDecision(
                user_id=user_id,
                username="unknown",
                resource=resource,
                action=action,
                permission=permission,
                decision="DENY",
                reason="Identidade não encontrada no diretório corporativo.",
            )

        username = user.get("username", user_id)
        status = str(user.get("status", "inactive")).lower()
        effective_roles = tuple(self.get_effective_roles(user_id))

        if status != "active":
            return AccessDecision(
                user_id=user_id,
                username=username,
                resource=resource,
                action=action,
                permission=permission,
                decision="DENY",
                reason=f"Conta com status '{status}' bloqueada por política de ciclo de vida (Zero Trust).",
                effective_roles=effective_roles,
            )

        violations = self.detect_active_sod_violations(user_id)
        critical_violations = [
            v for v in violations if str(v.get("severity", "")).upper() == "CRITICAL"
        ]
        if critical_violations:
            rule_ids = tuple(v["rule_id"] for v in critical_violations)
            summary = "; ".join(
                f"{v['rule_id']} ({' + '.join(v['conflicting_roles'])})"
                for v in critical_violations
            )
            return AccessDecision(
                user_id=user_id,
                username=username,
                resource=resource,
                action=action,
                permission=permission,
                decision="DENY",
                reason=f"Bloqueio automático Fail-Safe por violação crítica de SoD ativa: {summary}.",
                effective_roles=effective_roles,
                blocked_by_sod=True,
                sod_violations=rule_ids,
            )

        permissions_map = self.get_effective_permissions(user_id)
        granting_role = permissions_map.get(permission)
        if granting_role is not None:
            direct_roles = set(user.get("roles", []))
            origin = (
                "atribuição direta"
                if granting_role in direct_roles
                else "herança hierárquica de papel"
            )
            return AccessDecision(
                user_id=user_id,
                username=username,
                resource=resource,
                action=action,
                permission=permission,
                decision="ALLOW",
                reason=f"Acesso concedido via {origin} pelo papel '{granting_role}'.",
                granting_role=granting_role,
                effective_roles=effective_roles,
            )

        return AccessDecision(
            user_id=user_id,
            username=username,
            resource=resource,
            action=action,
            permission=permission,
            decision="DENY",
            reason=f"Privilégio insuficiente: nenhum papel efetivo concede '{permission}'.",
            effective_roles=effective_roles,
        )
