# Demonstração curta — ProbeKit

Roteiro prático (~5 minutos) usando exclusivamente o laboratório local com dados fictícios (`experiments/sqlite_control.py`), sem necessidade de Docker ou OWASP Juice Shop.

---

## Opção 1 — Apresentação rápida no GitHub Codespaces / Bash

Se estiver no **GitHub Codespaces** (ou ambiente Bash com `.venv` configurada):

1. Pressione **`Ctrl+Shift+B`** (tarefa padrão definida em [.vscode/tasks.json](../.vscode/tasks.json)) ou execute:
   ```bash
   bash scripts/demo_codespace.sh
   ```
2. O script executa automaticamente:
   - Validação de confinamento de escopo (bloqueio pré-rede de `http://example.com` com código `2`);
   - Subida do laboratório local em `127.0.0.1:8005`;
   - `discover` e `scan` integrado (`sqli`, `xss` com `--xss-browser` automático quando há Node + navegador, e `exposure` com perfis `config backup`);
   - Verificação criptográfica dos manifestos com `verify-report`;
   - Impressão da comparação rota vulnerável vs. controle seguro e tabela consolidada no terminal, salvando os artefatos em `demo_output/` e encerrando o servidor ao final.

---

## Opção 2 — Demonstração local passo a passo (Windows 11 / PowerShell)

Prepare o ambiente conforme o [README](../README.md) e abra dois terminais PowerShell na raiz do repositório. Para confirmação XSS em navegador (`--xss-browser`), tenha Node.js 24 e Edge/Chrome instalados.

### 1. Iniciar o laboratório local

No **Terminal 1**:

```powershell
.\.venv\Scripts\python.exe -m experiments.sqlite_control --port 8005
```

O servidor escuta somente em `127.0.0.1`. A página `/probekit-lab` liga buscas SQLite por concatenação e *bindings*, reflexão HTML direta e escapada, e documentação pública. O catálogo de arquivos é testado no caminho raiz do laboratório.

### 2. Executar o scan integrado com os três módulos

No **Terminal 2** (usando `--evidence-profile restricted` para visualizar rotas e parâmetros legíveis na demonstração; fora da demo, o padrão da CLI é `shareable`):

```powershell
$env:PYTHONUTF8 = '1'
.\.venv\Scripts\python.exe main.py scan http://127.0.0.1:8005/probekit-lab --modules sqli xss exposure --exposure-profiles config backup --xss-browser --max-requests 100 --evidence-profile restricted --output reports/demo/three-modules.json
```

Resultado esperado com navegador disponível (**92 GETs**, 12 avaliações no total):

| Módulo | `confirmed` | `suspected` | `inconclusive` | `not_detected` | `reflected_safe` |
| --- | ---: | ---: | ---: | ---: | ---: |
| `sqli` | 1 | 0 | 0 | 3 | 0 |
| `xss` | 1 | 0 | 0 | 2 | 1 |
| `exposure` | 2 | 0 | 0 | 2 | 0 |

* **SQLi:** `confirmed` na rota por concatenação; `not_detected` na rota parametrizada (e nos parâmetros das rotas XSS/documentação).
* **XSS:** `confirmed` via callback inofensivo no replay isolado; HTML escapado classificado como `reflected_safe`. *(Sem Node/Edge, omita `--xss-browser`: o XSS vulnerável permanece `suspected`.)*
* **Exposure:** `confirmed` para `.env` e `backup.sql` fictícios; `not_detected` para arquivos bloqueados/ausentes.

### 3. Inspecionar achados, manifesto e orçamento compartilhado

Verifique a integridade do manifesto offline e inspecione `reports/demo/findings.json` e `reports/demo/three-modules.json`:

```powershell
.\.venv\Scripts\python.exe main.py verify-report reports/demo/three-modules.json.manifest.json

$demoReport = Get-Content -Raw -Encoding UTF8 reports/demo/three-modules.json | ConvertFrom-Json
$demoReport.summary | Format-List
$demoReport.exposure_results | Select-Object url, @{Name='resultado'; Expression={$_.assessment.outcome}}
```

Para demonstrar o **orçamento compartilhado** sem falsos negativos (`--max-requests 84`):

```powershell
.\.venv\Scripts\python.exe main.py scan http://127.0.0.1:8005/probekit-lab --modules sqli xss exposure --exposure-profiles config backup --xss-browser --max-requests 84 --evidence-profile restricted --output reports/demo/budget-84.json
```

São consumidos `84/84` GETs, com os dois arquivos de backup registrados como alvos ignorados por falta de saldo (nunca convertidos em `not_detected`).

Para demonstrar a **resistência a fallback HTML HTTP 200** no módulo `exposure`:

```powershell
.\.venv\Scripts\python.exe main.py http://127.0.0.1:8005/exposure-lab/fallback/ --module exposure --exposure-profiles config backup --max-requests 16 --output reports/demo/fallback.json
```

Todos os caminhos retornam `not_detected` apesar do HTTP 200, pois correspondem aos controles inexistentes e têm conteúdo HTML.

---

## 4. Encerrar e resumir limites

Encerre o laboratório no Terminal 1 com `Ctrl+C`. Para arquitetura completa e resultados da avaliação experimental, consulte [Arquitetura](ARQUITETURA.md) e [Resultados experimentais](RESULTADOS_EXPERIMENTAIS.md).
