# Arquitetura Técnica: RBAC Hierárquico, PEP/PDP e Segregação de Funções (SoD)

Este documento detalha a modelagem de controle de acesso, o fluxo de decisão em tempo de execução e os controles preventivos e detectivos de Governança de Identidades (IGA) implementados no repositório **RBAC-Access-Control**.

---

## 1. Fundamentação no Modelo NIST RBAC

A arquitetura combina dois níveis clássicos da especificação **NIST RBAC (INCITS 359 / NIST SP 800-53)**:

1. **Hierarchical RBAC (Nível 2):** Os papéis são organizados em um grafo acíclico direcionado (DAG) através da propriedade `inherits_from`. Papéis especializados herdam automaticamente as permissões de papéis base (por exemplo, `SOC_Analyst_N2` $\rightarrow$ `SOC_Analyst_N1` $\rightarrow$ `Employee_Base`), reduzindo a duplicação de políticas e simplificando o provisionamento. O motor (`RBACEngine`) utiliza busca em largura (BFS) com controle de nós visitados para evitar loops infinitos mesmo diante de configurações acidentalmente cíclicas.
2. **Constrained RBAC / Separation of Duties (Nível 3):** Sobre a hierarquia, aplicam-se restrições de exclusão mútua estática e dinâmica (`sod_rules.json`), garantindo que combinações tóxicas de papéis não possam coexistir em um mesmo usuário sem bloqueio e alerta de conformidade.

---

## 2. Matriz Corporativa de Papéis e Permissões

| Papel (`Role`) | Herda de (`inherits_from`) | Escopo Departamental | Permissões Diretas (`recurso:acao`) |
| :--- | :--- | :--- | :--- |
| `Employee_Base` | — | `Corporate` | `portal:read_profile`, `ticket:create_support`, `docs:read_internal` |
| `Finance_Analyst` | `Employee_Base` | `Finance` | `finance:read_ledger`, `finance:create_payment`, `finance:export_invoices` |
| `Finance_Approver` | `Employee_Base` | `Finance` | `finance:read_ledger`, `finance:approve_payment`, `finance:reject_payment` |
| `IT_Helpdesk` | `Employee_Base` | `IT Operations` | `ticket:manage_all`, `iam:reset_mfa`, `iam:unlock_account` |
| `IAM_Admin` | `IT_Helpdesk` | `Information Security / IAM` | `iam:provision_user`, `iam:deprovision_user`, `iam:assign_role`, `iam:modify_policy` |
| `SOC_Analyst_N1` | `Employee_Base` | `Security Operations` | `soc:read_siem`, `soc:triage_alert`, `soc:query_edr` |
| `SOC_Analyst_N2` | `SOC_Analyst_N1` | `Security Operations` | `soc:isolate_host`, `soc:block_ioc`, `soc:forensics_collect` |
| `DevOps_Deployer` | `Employee_Base` | `Platform Engineering` | `infra:read_cluster`, `infra:deploy_staging`, `infra:deploy_prod`, `infra:rotate_secrets` |
| `Internal_Auditor` | `Employee_Base` | `Governance & Risk` | `iam:audit_logs`, `finance:read_ledger`, `soc:read_siem`, `compliance:export_evidence` |

---

## 3. Catálogo de Regras SoD (Combinações Tóxicas)

O validador verifica conflitos considerando **todos os papéis efetivos** (diretos + herdados). Assim, um usuário com `SOC_Analyst_N2` e `IAM_Admin` também dispara a regra `SOD-004` por herdar `SOC_Analyst_N1`.

| ID | Regra | Papéis Conflitantes | Severidade | Referência Normativa |
| :--- | :--- | :--- | :--- | :--- |
| `SOD-001` | Criação vs. Aprovação de Pagamentos | `Finance_Analyst` + `Finance_Approver` | `CRITICAL` | SOX Sec. 404, ISO 27001 A.5.3, NIST AC-5 |
| `SOD-002` | Administração IAM vs. Auditoria Interna | `IAM_Admin` + `Internal_Auditor` | `CRITICAL` | ISO 27001 A.5.3, NIST AC-5 / AU-9, SOX ITGC |
| `SOD-003` | Deploy em Produção vs. Aprovação Financeira | `DevOps_Deployer` + `Finance_Approver` | `HIGH` | SOX ITGC, ISO 27001 A.5.3, NIST AC-5 |
| `SOD-004` | Operação de SOC vs. Administração IAM | `SOC_Analyst_N1` + `IAM_Admin` | `HIGH` | NIST AC-5 / AC-6, ISO 27001 A.5.3, CIS 6.8 |
| `SOD-005` | Deploy em Produção vs. Auditoria Interna | `DevOps_Deployer` + `Internal_Auditor` | `HIGH` | ISO 27001 A.5.3, NIST AC-5 |

---

## 4. Fluxo de Decisão PEP / PDP (Zero Trust & Fail-Safe)

Na arquitetura de controle de acesso:
- **PEP (Policy Enforcement Point):** Simulado pelo módulo `src/main.py`, intercepta a tentativa de acesso (`user_id`, `resource`, `action`) e emite telemetria estruturada estilo SIEM.
- **PDP (Policy Decision Point):** Implementado pela classe `RBACEngine` (`src/rbac_engine.py`), avalia o contexto da identidade, estado do ciclo de vida, conflitos críticos de SoD e permissões herdadas antes de retornar `ALLOW` ou `DENY`.

```mermaid
flowchart TD
    A["PEP: Requisição (user_id, recurso:acao)"] --> B{"PDP: Usuário existe no diretório?"}
    B -- "Não" --> Z1["DENY: Identidade desconhecida"]
    B -- "Sim" --> C{"Status da conta == 'active'?"}
    C -- "Não (terminated/inactive)" --> Z2["DENY: Bloqueio Zero Trust de Ciclo de Vida"]
    C -- "Sim" --> D["Resolver papéis efetivos (BFS sem ciclos)"]
    D --> E{"Violação SoD CRITICAL ativa?"}
    E -- "Sim" --> Z3["DENY (Fail-Safe): Bloqueio automático por SoD"]
    E -- "Não" --> F{"Algum papel efetivo concede recurso:acao?"}
    F -- "Sim" --> G["ALLOW: Retorna papel concedente e log SIEM"]
    F -- "Não" --> Z4["DENY: Privilégio insuficiente (Least Privilege)"]
```

---

## 5. Prevenção de Privilege Creep e Revisões Periódicas (Access Reviews)

*Privilege Creep* ocorre quando colaboradores acumulam acessos ao longo do tempo — tipicamente ao mudar de área (**Mover**) sem revogação dos papéis antigos — ou quando contas desligadas (**Leaver**) permanecem com privilégios residuais ativos no provedor de identidade (IdP).

### Controles Implementados pelo `SoDValidator`

1. **Detecção de Contas Órfãs / Leaver (`ORPHAN_TERMINATED_ACCOUNT`):** Identidades com `status != "active"` que ainda possuam papéis atribuídos em `users_directory.json` são marcadas como achado `CRITICAL` e bloqueadas imediatamente no PDP.
2. **Detecção de Deriva Departamental (`CROSS_DEPARTMENT_ROLE_DRIFT`):** Cruza o departamento atual do colaborador (e `previous_department`) com o `department_scope` esperado de cada papel atribuído (ex.: usuário de `Finance` retendo `IT_Helpdesk`).
3. **Controle de SLA de Certificação (`STALE_ACCESS_REVIEW`):** Verifica se `last_access_review` ultrapassou o limite corporativo configurado (`access_review_max_age_days = 180`), apontando identidades que precisam entrar em campanha de recertificação (*User Access Review*).

### Boas Práticas Operacionais Recomendadas

- Integrar eventos de RH (Workday/SuccessFactors) ao IdP para revogação automática no fluxo **Joiner-Mover-Leaver (JML)**.
- Executar `python3 -m src.main --audit --export-report reports/sod_audit.json` em pipelines agendados (CI/CD ou SOAR) antes de janelas de auditoria SOX/ISO 27001.
- Exigir aprovação de dois gestores (*Four-Eyes Principle*) e análise preventiva de conflito SoD (*Preventive SoD Check*) antes da concessão de qualquer novo papel.
