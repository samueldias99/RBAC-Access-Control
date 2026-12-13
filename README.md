# RBAC-Access-Control — Governança de Acessos, RBAC Hierárquico e Segregação de Funções (SoD)

Projeto prático de **Identity & Access Management (IAM)** e **Identity Governance & Administration (IGA)** simulando um ambiente corporativo com motor de decisão de acesso (**PDP**), resolução hierárquica de papéis, bloqueio *Fail-Safe / Zero Trust* para conflitos de **Segregação de Funções (SoD)** e detecção automatizada de **Privilege Creep** e contas desligadas com acessos residuais.

---

## Visão Geral do Projeto

Em ambientes corporativos sujeitos a auditorias (SOX, ISO 27001, PCI-DSS), conceder permissões apenas por listas planas gera explosão de papéis, acúmulo indevido de privilégios (*Privilege Creep*) e combinações tóxicas que permitem fraudes ou comprometimento da independência de auditoria.

Este repositório implementa em **Python puro (Standard Library)** — com suíte de testes em `pytest` — um laboratório completo de engenharia de IAM/GRC:

- **Motor RBAC Hierárquico (`src/rbac_engine.py`):** Atua como *Policy Decision Point (PDP)*, resolvendo herança recursiva de papéis sem loops infinitos e aplicando bloqueio automático `DENY` quando uma violação crítica de SoD está ativa.
- **Auditor IGA / SoD (`src/sod_validator.py`):** Varre o diretório de identidades, detecta combinações tóxicas (diretas ou herdadas), identifica contas desligadas com papéis residuais (*Orphan/Leaver*) e alerta movimentações entre áreas sem revogação de acessos antigos.
- **Simulador PEP & CLI (`src/main.py`):** Executa auditorias completas, consulta pontual de permissões (`--check`) e simulação de requisições com logs estruturados em JSON no estilo **SIEM/IAM**.

---

## Estrutura do Repositório

```text
RBAC-Access-Control/
├── README.md
├── requirements.txt
├── .gitignore
├── config/
│   ├── roles_matrix.json         # Hierarquia de papéis e permissões granulares (recurso:acao)
│   ├── sod_rules.json            # Catálogo de regras de Segregação de Funções (SoD)
│   └── users_directory.json      # Diretório simulado (conformes, Privilege Creep, Leaver e violações SoD)
├── src/
│   ├── __init__.py
│   ├── rbac_engine.py            # Motor de decisão (PDP), herança BFS e Fail-Safe SoD
│   ├── sod_validator.py          # Auditor de conformidade SoD, Privilege Creep e exportação JSON
│   └── main.py                   # CLI corporativa (--audit, --simulate, --check)
├── tests/
│   └── test_rbac_sod.py          # Testes unitários cobrindo herança, ciclos, Zero Trust e SoD
└── docs/
    ├── rbac_architecture.md      # Matriz detalhada, diagrama Mermaid PEP/PDP e guia JML/Access Review
    └── images/                   # Capturas de tela do terminal (auditoria e simulação SIEM)
```

---

## Matriz de Papéis e Regras SoD

### Papéis Corporativos (`config/roles_matrix.json`)

| Papel | Herda de | Permissões Principais (`recurso:acao`) |
| :--- | :--- | :--- |
| `Employee_Base` | — | `portal:read_profile`, `ticket:create_support`, `docs:read_internal` |
| `Finance_Analyst` | `Employee_Base` | `finance:read_ledger`, `finance:create_payment`, `finance:export_invoices` |
| `Finance_Approver` | `Employee_Base` | `finance:read_ledger`, `finance:approve_payment`, `finance:reject_payment` |
| `IT_Helpdesk` | `Employee_Base` | `ticket:manage_all`, `iam:reset_mfa`, `iam:unlock_account` |
| `IAM_Admin` | `IT_Helpdesk` | `iam:provision_user`, `iam:deprovision_user`, `iam:assign_role`, `iam:modify_policy` |
| `SOC_Analyst_N1` | `Employee_Base` | `soc:read_siem`, `soc:triage_alert`, `soc:query_edr` |
| `SOC_Analyst_N2` | `SOC_Analyst_N1` | `soc:isolate_host`, `soc:block_ioc`, `soc:forensics_collect` |
| `DevOps_Deployer` | `Employee_Base` | `infra:read_cluster`, `infra:deploy_staging`, `infra:deploy_prod`, `infra:rotate_secrets` |
| `Internal_Auditor` | `Employee_Base` | `iam:audit_logs`, `finance:read_ledger`, `soc:read_siem`, `compliance:export_evidence` |

### Regras de Segregação de Funções (`config/sod_rules.json`)

| Regra | Combinação Tóxica | Severidade | Risco Corporativo | Compliance |
| :--- | :--- | :--- | :--- | :--- |
| `SOD-001` | `Finance_Analyst` + `Finance_Approver` | `CRITICAL` | Usuário cria e aprova o próprio pagamento (fraude financeira). | SOX 404, ISO 27001 A.5.3, NIST AC-5 |
| `SOD-002` | `IAM_Admin` + `Internal_Auditor` | `CRITICAL` | Administrador altera acessos e audita os próprios logs. | ISO 27001 A.5.3, NIST AC-5/AU-9, SOX |
| `SOD-003` | `DevOps_Deployer` + `Finance_Approver` | `HIGH` | Alteração de código produtivo combinada com aprovação financeira. | SOX ITGC, ISO 27001 A.5.3, NIST AC-5 |
| `SOD-004` | `SOC_Analyst_N1` + `IAM_Admin` | `HIGH` | Monitoramento de alertas combinado com manipulação de identidades. | NIST AC-5/AC-6, ISO 27001 A.5.3 |
| `SOD-005` | `DevOps_Deployer` + `Internal_Auditor` | `HIGH` | Auditor com privilégio de deploy em produção. | ISO 27001 A.5.3, NIST AC-5 |

---

## Arquitetura de Decisão (PEP / PDP)

1. O **PEP (`src/main.py`)** recebe a requisição `(user_id, recurso:acao)` e encaminha ao **PDP (`RBACEngine`)**.
2. O PDP verifica a existência e o status da identidade (`active` vs. `terminated`).
3. Em seguida, resolve os **papéis efetivos** por herança hierárquica sem loops infinitos.
4. Caso exista violação **CRITICAL** de SoD ativa, aplica **bloqueio automático Fail-Safe (`DENY`)**, impedindo até mesmo ações que o usuário teria individualmente.
5. Sem conflitos impeditivos, verifica se algum papel efetivo concede a permissão solicitada e registra o papel concedente no evento de auditoria.

Para o diagrama completo em Mermaid e detalhamento de controles JML/*Access Reviews*, consulte [docs/rbac_architecture.md](docs/rbac_architecture.md).

---

## Como Executar

### 1. Preparar ambiente (opcional — a aplicação usa apenas Python Standard Library)

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

### 2. Executar Auditoria Completa de SoD e Privilege Creep

```bash
python3 -m src.main --audit
```

Exportando o relatório estruturado em JSON:

```bash
python3 -m src.main --audit --export-report reports/sod_audit.json
```

### 3. Simular Tentativas de Acesso (Logs Estruturados SIEM / IAM)

```bash
python3 -m src.main --simulate
```

### 4. Consultar Autorização Pontual (`--check`)

```bash
python3 -m src.main --check --user usr-1001 --perm finance:create_payment
python3 -m src.main --check --user usr-1007 --perm finance:approve_payment
```

### 5. Executar Testes Unitários com Pytest

```bash
pytest -v
```

---

## Evidências Visuais (Terminal)

> Espaço reservado para capturas de tela da execução em ambiente real (adicione os arquivos PNG em `docs/images/`):

- `docs/images/audit_report.png` — Saída do comando `python3 -m src.main --audit` destacando violações `SOD-001`, `SOD-002`, *Privilege Creep* e conta *Leaver*.
- `docs/images/siem_simulation.png` — Saída do comando `python3 -m src.main --simulate` exibindo eventos JSON `ALLOW` e `DENY`.

---

## Referências Normativas

- **NIST SP 800-53 Rev. 5:** *AC-5 (Separation of Duties)*, *AC-6 (Least Privilege)*, *AC-2 (Account Management)* e *AU-9 (Protection of Audit Information)*.
- **ISO/IEC 27001:2022:** *Controle A.5.3 (Segregação de funções)*, *A.5.15 (Controle de acesso)* e *A.5.18 (Direitos de acesso)*.
- **Sarbanes-Oxley Act (SOX) Section 404:** Controles Gerais de TI (ITGC) e prevenção de conflitos financeiros.
