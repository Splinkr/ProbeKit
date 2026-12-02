# Suíte de testes automatizados

A suíte automatizada do ProbeKit `0.2.0` possui **579 testes** distribuídos em **25 arquivos** em [tests/](../tests/), cobrindo contratos de escopo, transporte HTTP isolado, descoberta HTML, detectores SQLi/XSS/Exposure (incluindo 8 casos com replay em navegador real), privacidade, limites de recursos, integridade de relatórios e o avaliador experimental.

Todos os testes de rede utilizam servidores loopback efêmeros locais, sem acessar sites externos.

---

## Organização da suíte (579 casos)

| Arquivo | Casos | Contratos verificados |
| --- | ---: | --- |
| [tests/test_analysis_summary.py](../tests/test_analysis_summary.py) | 20 | Separação entre `collection_status` e `analysis_summary`, schema `2.0` e agregação |
| [tests/test_bootstrap_integrity.py](../tests/test_bootstrap_integrity.py) | 3 | Integridade SHA-256 do cache `uv` (`scripts/uv-integrity.ps1`) e requisitos com hashes *(Windows)* |
| [tests/test_checkpoint_contract.py](../tests/test_checkpoint_contract.py) | 4 | Retentativas em bloqueios transitórios no Windows, preservação de JSON anterior e atomicidade |
| [tests/test_cli_process_contract.py](../tests/test_cli_process_contract.py) | 16 | Execução da CLI em subprocessos reais, códigos de saída (`0`, `1`, `2`) e consistência terminal/JSON |
| [tests/test_discovery_cli.py](../tests/test_discovery_cli.py) | 13 | Subcomando `discover`, limites e códigos de saída na CLI |
| [tests/test_discovery_contract.py](../tests/test_discovery_contract.py) | 28 | Crawler BFS em mesma origem, normalização, links/formulários `GET` e bloqueio de redirects |
| [tests/test_evidence_contract.py](../tests/test_evidence_contract.py) | 8 | Comparação HTTP, coleta parcial, UTF-8 e exclusão de corpos e segredos |
| [tests/test_evidence_privacy.py](../tests/test_evidence_privacy.py) | 37 | Perfis `shareable`/`restricted`, HMAC em memória, ACL/permissões, mascaramento e preservação de checks/roles |
| [tests/test_execution_reliability.py](../tests/test_execution_reliability.py) | 27 | Robustez de execução, timeouts, falhas de transporte e consistência de estados |
| [tests/test_experimental_evaluation.py](../tests/test_experimental_evaluation.py) | 35 | Métricas PK-F3, abstenções, estrato mitigado, heurística B, hashes do catálogo e exportação offline *(requer `.venv-evaluation` + clone Juice Shop)* |
| [tests/test_exposure_contract.py](../tests/test_exposure_contract.py) | 54 | Perfis `config`/`backup`/`repository`, fallback HTTP 200, páginas de erro, sigilo e orçamento |
| [tests/test_findings_report.py](../tests/test_findings_report.py) | 36 | Deduplicação de `findings.json`, impacto/mitigação e consistência entre relatório técnico e resumo |
| [tests/test_general_sqli.py](../tests/test_general_sqli.py) | 32 | Múltiplos parâmetros, JSON/HTML/texto, `like`/`quoted`, instabilidade e página de erro |
| [tests/test_http_decoding.py](../tests/test_http_decoding.py) | 14 | Decodificação de charsets HTTP e tratamento de bytes inválidos |
| [tests/test_report_integrity.py](../tests/test_report_integrity.py) | 19 | Manifesto `1.0`, verificação SHA-256, `verify-report` e detecção de adulteração |
| [tests/test_request_deadline.py](../tests/test_request_deadline.py) | 5 | Prazo máximo `--request-deadline` em respostas lentas no worker `ProcessTransport` |
| [tests/test_resource_limits.py](../tests/test_resource_limits.py) | 21 | Cotas `--max-urls`, `--max-candidates`, `--max-url-length`, `--max-metadata-bytes`, `--max-total-body-bytes` |
| [tests/test_safe_presentation.py](../tests/test_safe_presentation.py) | 8 | Neutralização de sequências de controle (`safe_text`) e proteção do `SafeArgumentParser` |
| [tests/test_scan_pipeline.py](../tests/test_scan_pipeline.py) | 42 | Pipeline `scan` integrado, orçamento global compartilhado, deduplicação e interrupção `Ctrl+C` |
| [tests/test_scope_contract.py](../tests/test_scope_contract.py) | 40 | Confinamento loopback IPv4/IPv6, normalização `localhost`, rejeição pré-rede e planos SQLi |
| [tests/test_sqli_decision_contract.py](../tests/test_sqli_decision_contract.py) | 21 | Regras de decisão SQLi (`confirmed`, `suspected`, `not_detected`, `inconclusive`) |
| [tests/test_sqlite_evaluation_contract.py](../tests/test_sqlite_evaluation_contract.py) | 16 | Aplicação SQLite real (`experiments/sqlite_control.py`), controles e inversão de rotas |
| [tests/test_terminal_contract.py](../tests/test_terminal_contract.py) | 10 | Tabela resumo no terminal, contagem de avaliações e fluxos de três módulos |
| [tests/test_transport_contract.py](../tests/test_transport_contract.py) | 22 | Cliente HTTP real, status, redirects desativados, isolamento de cookies, proxy, gzip e limites |
| [tests/test_xss_contract.py](../tests/test_xss_contract.py) | 48 | Reflexão, parser de contexto, escape, CSP, 8 casos com navegador real isolado e orçamento |

---

## Como executar

### Suíte completa (Windows, ambiente de avaliação — 579 testes)

```powershell
.\.venv-evaluation\Scripts\python.exe -m pytest -q
.\.venv-evaluation\Scripts\python.exe -m pip check
```

### Suíte principal sem o módulo de avaliação experimental (Windows — `.venv` padrão, 544 testes)

```powershell
.\.venv\Scripts\python.exe -m pytest -q --ignore=tests/test_experimental_evaluation.py
.\.venv\Scripts\python.exe -m pip check
```

### Codespaces / Linux (541 testes core)

Em containers Linux (sem PowerShell/Windows bootstrap nem `matplotlib`/Juice Shop instalados), ignore os dois arquivos específicos de ambiente Windows/avaliação:

```bash
python3 -m pytest -q --ignore=tests/test_bootstrap_integrity.py --ignore=tests/test_experimental_evaluation.py
```

*(Esse comando também está disponível via tarefa do VS Code em [.vscode/tasks.json](../.vscode/tasks.json) e via `bash scripts/demo_codespace.sh --com-testes`.)*
