# Arquitetura do ProbeKit (v0.2.0)

`main.py` valida argumentos, aplica confinamento estrito a `localhost` / loopback antes de qualquer tráfego e aciona o modo solicitado (`baseline`, `discover`, execução direta por `--module`, `scan` integrado ou `verify-report` offline).

```mermaid
flowchart TD
    CLI["main.py (CLI)"] --> Direct["Execução direta (--module baseline|sqli|xss|exposure)"]
    CLI --> Discover["discover: inventário HTML estático"]
    CLI --> Scan["pipeline.run_scan"]
    CLI --> Verify["verify-report: verificação SHA-256 offline"]
    Scan --> Crawl["discovery.crawl (BFS mesma origem)"]
    Crawl --> Targets["Seleção, deduplicação e orçamento global"]
    Targets --> SQLi["Módulo SQLi"]
    Targets --> XSS["Módulo XSS (+ replay opcional em navegador)"]
    Targets --> Exposure["Módulo Exposure (catálogo fechado)"]
    SQLi --> Privacy["privacy.EvidencePolicy (shareable / restricted)"]
    XSS --> Privacy
    Exposure --> Privacy
    Direct --> Privacy
    Discover --> Privacy
    Scan --> HTTP["ScopedHttpClient + ProcessTransport (worker com deadline)"]
    Privacy --> Report["reporter: technical.json + findings.json + .manifest.json"]
    Report --> Terminal["terminal: tabela resumida e saída segura"]
```

## Camadas e módulos em `scanner/`

| Camada | Arquivos e responsabilidades |
| --- | --- |
| **CLI** | `main.py`: subcomandos (`discover`, `scan`, `verify-report`), execução direta (`--module`), validação prévia, saída no terminal e códigos de saída (`0`, `1`, `2`, `130`). |
| **Escopo e transporte** | `targets.py`: normalização de `localhost` para `127.0.0.1` e bloqueio pré-rede de alvos externos.<br>`http_client.py`, `transport.py`, `transport_worker.py`, `decoding.py`: cliente HTTP somente `GET` sem redirects/cookies/proxies, worker isolado por subprocesso com `--request-deadline` (padrão `15 s`), leitura limitada por bytes e decodificação segura. |
| **Orçamento e cotas** | `resources.py`: controle global de URLs (`--max-urls 1000`), candidatos (`--max-candidates 2000`), tamanho de URL (`8192`), metadados (`8 MiB`) e bytes de corpo acumulados (`32 MiB`). |
| **Descoberta** | `discovery.py`: parser HTML padrão (`html.parser`), busca em largura (BFS) na mesma origem, normalização e extração de links/formulários `GET`. |
| **Pipeline integrado** | `pipeline.py`: compartilha o cliente HTTP e o orçamento entre descoberta e detectores, deduplica alvos, registra ignorados e salva checkpoints atômicos. |
| **SQLi** | `sqli_plans.py` (planos `like`/`quoted`), `modules/sqli.py` (execução), `sqli_features.py` (extração estrutural JSON/HTML/texto), `sqli_classification.py` (10 critérios e decisão). |
| **XSS refletido** | `query.py` (substituição isolada de parâmetro `GET`), `modules/xss.py` (marcadores `WVX`), `xss_analysis.py` (análise de contexto/escape e decisão), `xss_browser.py` + `scripts/confirm-xss.mjs` (replay local isolado sem rede). |
| **Exposição de arquivos** | `exposure_profiles.py` (catálogo fechado de 5 caminhos em 3 perfis), `modules/exposure.py` (4 `GET`s por arquivo), `exposure_analysis.py` (assinaturas estruturais e detecção de fallback), `exposure_models.py` (modelo sem atributo de corpo). |
| **Privacidade e relatórios** | `privacy.py` (`EvidencePolicy`: perfis `shareable` e `restricted`), `private_files.py` (ACL restrita no Windows / modo `0700` no POSIX), `reporter.py` (schema `2.0`, manifesto `1.0`, escrita atômica e `read_verified_reports`), `findings_report.py` (`findings.json` deduplicado), `report_state.py`, `models.py`. |
| **Apresentação** | `terminal.py`: neutralização de sequências de controle (`safe_text`/`safe_print`), `SafeArgumentParser` e tabela consolidada por módulo. |
| **Referências HTTP** | `core.py`, `analyzer.py`: coleta `baseline` e comparação observacional (similaridade isolada nunca gera vulnerabilidade). |
| **Validação e experimentos** | `experiments/` (servidores fictícios com gabarito, benchmark de comparação, regras IDS e avaliador PK-F3) e `tests/` (suíte `pytest` completa). |

## Contratos operacionais e de privacidade

* **Orçamento compartilhado:** o `scan` contabiliza todas as tentativas de `GET`, incluindo falhas/interrupções após reserva do ID. Antes de iniciar cada análise, verifica se há saldo suficiente para o plano completo (`samples + 8` por parâmetro SQLi/XSS; `samples + 2` por arquivo Exposure). Alvos sem saldo são registrados em `ignored_targets`, nunca convertidos em negativos.
* **Replays XSS sem rede:** quando `--xss-browser` é ativado, `scripts/confirm-xss.mjs` reexecuta localmente apenas os bytes já coletados, em perfil temporário limpo, preservando CSP e bloqueando toda requisição de rede.
* **Schema `2.0`, manifesto `1.0` e perfis de evidência:** `write_reports` grava o relatório técnico, o resumo `findings.json` e o manifesto `.manifest.json` com hashes SHA-256 verificáveis offline via `main.py verify-report`.
  * No perfil padrão **`shareable`**, URLs, caminhos e nomes de parâmetros são substituídos por IDs opacos derivados via HMAC-SHA256 com chave aleatória em memória; payloads, textos livres e cabeçalhos técnicos são omitidos.
  * No perfil **`restricted`**, detalhes de reprodução são preservados em diretórios/arquivos com permissões restritas e mascaramento de credenciais/parâmetros sensíveis (`[REDACTED]`).
  * **Em ambos os perfis**, corpos HTTP, cookies, cabeçalhos de autenticação e valores/chaves encontrados pelo módulo `exposure` nunca são persistidos.

Para detalhes dos critérios de classificação de cada módulo e suas limitações, consulte [Modelo de detecção](MODELO_DE_DETECCAO.md) e [Comparativo e limitações](COMPARATIVO_E_LIMITACOES.md).
