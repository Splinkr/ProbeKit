# Comparativo entre Ferramentas, Limitações Técnicas e Mitigações

Este documento contextualiza o posicionamento do **ProbeKit** frente a ferramentas consolidadas de segurança web, detalha onde o scanner se abstém ou não possui cobertura e consolida os impactos e medidas de mitigação para as três classes de vulnerabilidade analisadas.

Para o protocolo completo de medição empírica e resultados detalhados de campanha, consulte também [Comparação com sqlmap e ZAP](COMPARACAO_FERRAMENTAS.md), [Resultados experimentais](RESULTADOS_EXPERIMENTAIS.md) e [Impacto e mitigação](IMPACTO_E_MITIGACAO.md).

---

## 1. Comparativo: ProbeKit vs. Ferramentas Consolidadas

| Ferramenta | Escopo | Falhas detectadas | Método de detecção | Controle de falsos positivos | Invasividade | Limitações principais |
| --- | --- | --- | --- | --- | --- | --- |
| **ProbeKit** | Exclusivamente `localhost` / loopback (`127.0.0.1`, `[::1]`), somente requisições `GET` | SQL Injection (textual), XSS refletido, exposição de 5 caminhos sensíveis (`config`, `backup`, `repository`) | Detecção diferencial determinística: comparação entre *baseline*, sondas, controles negativos e hashes estruturais (com replay local opcional em navegador para XSS) | Alto: `confirmed` exige 100% dos critérios + controles negativos; declara `suspected` / `inconclusive` quando há incerteza (0 FPs confirmados em 165 execuções controladas) | Mínima: apenas leitura via `GET`, sem escrita, sem autenticação e sem extração de dados; orçamento limitado | Não cobre `POST`/JSON body/headers, autenticação, SPAs via JS na descoberta, SQLi *time-based*/numérica/`UNION`, Stored/DOM XSS ou caminhos fora do catálogo |
| **OWASP ZAP** | Aplicações web gerais (alvos arbitrários autorizados via proxy e spider) | Ampla cobertura (OWASP Top 10: SQLi, XSS, cabeçalhos, misconfigurations, SSRF etc.) | Varredura passiva + varredura ativa com múltiplas regras e *crawling* tradicional e AJAX | Médio/Variável: classifica por risco e nível de confiança, mas não adota classe dedicada de abstenção controlada como contrato único | Média a alta na varredura ativa (envia payloads variados em formulários e APIs) | Requer configuração de política/contexto e triagem manual de alertas de baixa/média confiança |
| **SQLMap** | Focado em bancos de dados (alvos arbitrários autorizados; `GET`, `POST`, cookies, headers) | SQL Injection em múltiplos SGBDs (MySQL, PostgreSQL, SQLite, MSSQL, Oracle etc.) | Sondagem automatizada: *boolean-based blind*, *error-based*, *time-based blind*, `UNION`, *stacked queries* e *out-of-band* | Alto para SQLi (valida múltiplas técnicas e parâmetros antes de marcar injetável) | Alta quando configurado além da detecção (enumeração, leitura e *dump* de tabelas; risco de sobrecarga em *time-based*) | Cobre exclusivamente SQL Injection (não detecta XSS nem exposição de arquivos) e pode gerar alto volume de requisições dependendo de `--level` e `--risk` |
| **Nikto** | Servidores web e aplicações HTTP/HTTPS (alvos arbitrários autorizados) | Arquivos/diretórios perigosos, versões desatualizadas, cabeçalhos ausentes, CGI/configurações inseguras | Assinaturas estáticas e dicionário amplo de caminhos, status HTTP e banners conhecidos | Baixo a médio: historicamente suscetível a falsos positivos em servidores com respostas customizadas/fallback HTTP 200 | Média (alto volume de requisições de enumeração em curto período, facilmente ruidoso em logs/IDS) | Não realiza análise diferencial profunda de lógica de parâmetros (como SQLi booleana ou execução real de XSS em navegador) |
| **Burp Suite** | Plataforma completa de teste web (Proxy interceptador, Scanner ativo/passivo na edição Pro, Intruder, Repeater) | Cobertura ampla de vulnerabilidades web modernas, incluindo falhas lógicas assistidas por analista e DOM/OAST (Pro) | Interceptação manual + varredura ativa/passiva automatizada e interação *out-of-band* (Collaborator) | Alto na combinação humano + ferramenta (Professional); na versão Community o scanner automático não está incluído | Controlada pelo operador (de passiva no Proxy a altamente invasiva em Intruder/Active Scan) | Scanner automático completo exige licença comercial (Professional); curva de uso maior e sem restrição automática de escopo para ambiente acadêmico |

---

## 2. Limitações Técnicas do ProbeKit

Por ser uma ferramenta didática segura por construção, o ProbeKit prioriza **precisão com evidência auditável** em vez de cobertura irrestrita. Abaixo estão os pontos exatos onde ele não atua ou opta pela abstenção:

### 2.1 Descoberta HTML estática (`discover`)
* **Sem execução de JavaScript:** o *crawler* usa parser HTML padrão (`html.parser`) e segue apenas links (`<a>`) e formulários `GET` presentes no HTML retornado pelo servidor. Aplicações SPA (como rotas e APIs montadas dinamicamente via `fetch`/Angular/React no OWASP Juice Shop) ficam praticamente invisíveis à descoberta automática.
* **Formulários sem valor de referência:** campos `<form method="get">` sem valor inicial conhecido são registrados no inventário, mas **ignorados** na fase de análise (`form_reference_values_unavailable`), pois o scanner não inventa entradas arbitrárias.

### 2.2 Restrição de protocolo, sessão e navegação
* **Somente `GET`:** não envia `POST`, `PUT`, `DELETE`, corpos JSON, uploads ou *fuzzing* de cabeçalhos HTTP e cookies.
* **Sem autenticação ou manutenção de estado:** não realiza login, não reutiliza cookies entre requisições e não mantém sessão autenticada.
* **Sem redirecionamentos (`3xx`):** redirecionamentos nunca são seguidos; endpoints que respondem `301`/`302` ficam marcados como não analisados (`redirect_not_followed` ou `inconclusive`).

### 2.3 Limitações de SQL Injection (`sqli`)
* **Somente contexto textual entre aspas simples:** cobre os perfis `--sqli-context like` e `--sqli-context quoted`.
* **Técnicas não cobertas:** não testa SQLi em contexto numérico (sem aspas), SQLi temporal (*time-based blind*), consultas `UNION`, *stacked queries*, exploração *out-of-band*, nem injeção em cláusulas de escrita (`INSERT`/`UPDATE`/`DELETE`).
* **Dependência de assinaturas e estabilidade:** o critério `new_sql_error` busca assinaturas específicas de SQLite/Sequelize (`SQLITE_ERROR`, `SQLITE_MISUSE`, `SequelizeDatabaseError`) com status HTTP $\ge 400$. Endpoints com conteúdo dinâmico não determinístico (ex.: contador por requisição — caso diagnóstico `S12`), páginas de erro com HTTP 200 (`S13`) ou consultas em formato incompatível (`S14`) levam à abstenção (`inconclusive` ou `suspected`) para não gerar falsos positivos.

### 2.4 Limitações de XSS (`xss`)
* **Apenas XSS refletido em `GET`:** não detecta **XSS armazenado (Stored XSS)**, **DOM-based XSS** (manipulação pura no cliente sem reflexão do servidor) nem vetores que dependam de interação do usuário (como `onmouseover` ou `onfocus` com clique).
* **Dependência do navegador para `confirmed`:** sem Node.js 24 e Edge/Chrome disponíveis para `--xss-browser`, o scanner não afirma execução e limita o resultado máximo a `suspected`.
* **Falso positivo conhecido de suspeita:** em strings JavaScript corretamente escapadas com `\u003c` / `\u003e` dentro de `<script>` (caso `X06` do laboratório), a análise estática classifica o alvo como `suspected`; ao rodar `--xss-browser`, o replay confirma que o callback **não** executou, evitando falso `confirmed`.
* **CSP restritiva:** quando há Content Security Policy bloqueando scripts *inline* (`X10`), a reflexão permanece `suspected` e não é confirmada.

### 2.5 Limitações de Exposição de Arquivos (`exposure`)
* **Catálogo fechado de 5 caminhos:** verifica apenas `.env`, `config.ini`, `backup.sql`, `config.ini.bak` e `.git/HEAD` dentro do diretório-base configurado (`/` ou `--exposure-base-path`). Não faz força bruta de diretórios/wordlist livre.
* **Prova estrutural, não semântica:** confirma acessibilidade HTTP 200 estável, ausência de HTML/fallback e estrutura compatível (ex.: pares `CHAVE=valor`, `CREATE TABLE`/`INSERT INTO`, referência Git), mas **não** valida se credenciais encontradas estão ativas nem distingue sozinho um exemplo de configuração intencionalmente público de um segredo privado.

### 2.6 Confinamento e limites operacionais
* **Loopback obrigatório:** alvos externos são bloqueados antes de qualquer tráfego (`targets.py`).
* **Orçamentos rígidos:** limites como `--max-requests`, `--max-urls 1000`, `--max-candidates 2000`, `--max-body-bytes 1048576` e `--request-deadline 15` podem interromper a cobertura de alvos adicionais; alvos não testados por falta de saldo são registrados em `ignored_targets` e **nunca** convertidos em `not_detected`.

---

## 3. Impactos e Medidas de Mitigação Recomendadas

Nos laboratórios do ProbeKit o impacto é nulo (dados fictícios em SQLite somente leitura e *replay* local sem rede). Em uma aplicação real, as três classes de falha avaliadas apresentam os seguintes riscos e correções:

| Classe de falha | OWASP Top 10:2021 | Impacto potencial em produção | Princípios afetados | Mitigação primária recomendada | Defesa em profundidade (camadas adicionais) |
| --- | --- | --- | --- | --- | --- |
| **SQL Injection** | **A03:2021** — Injection | Leitura não autorizada de dados do banco, contorno de autenticação, alteração/exclusão de registros e possível execução de comandos em configurações permissivas | Confidencialidade, Integridade e Disponibilidade | Usar **consultas parametrizadas (*prepared statements* / *bindings*)**, separando código SQL de entrada do usuário | Utilizar ORM configurado sem concatenação manual, validação estrita por *allowlist* para identificadores dinâmicos, conta de banco com privilégio mínimo, suprimir mensagens de erro SQL para o cliente e aplicar WAF |
| **XSS Refletido** | **A03:2021** — Injection | Execução de scripts arbitrários no navegador da vítima, sequestro de sessão (roubo de tokens/cookies), captura de teclas, redirecionamento para *phishing* e ações autenticadas em nome do usuário | Confidencialidade e Integridade | Aplicar **codificação de saída contextual** (HTML body, atributo, string JavaScript, URL) antes de renderizar qualquer dado vindo da requisição | Adotar *frameworks*/templates com *auto-escaping* contextual, evitar APIs inseguras (`innerHTML`, `document.write`), definir **Content Security Policy (CSP)** restritiva e marcar cookies de sessão com `HttpOnly`, `Secure` e `SameSite` |
| **Exposição de Arquivos Sensíveis** | **A05:2021** — Security Misconfiguration | Vazamento de credenciais de banco e APIs (`.env`, `.ini`), exposição de esquema e dados em *dumps* (`backup.sql`), ou acesso a código-fonte e histórico (`.git/HEAD`), facilitando ataques encadeados | Confidencialidade (e Integridade/Disponibilidade se credenciais forem válidas) | **Remover artefatos sensíveis da raiz pública** do servidor web e bloquear o acesso a arquivos ocultos (`.env`, `.git/*`) e extensões de backup (`*.sql`, `*.bak`) | Gerenciar segredos via variáveis de ambiente ou cofre de segredos fora do repositório/webroot, revisar permissões de diretório (*directory listing* desativado) e **rotacionar imediatamente** qualquer chave ou senha que tenha sido exposta |

> **Observação metodológica:** conforme detalhado em [Impacto e mitigação](IMPACTO_E_MITIGACAO.md), uma classificação `not_detected` após aplicar correções confirma apenas que as sondas do ProbeKit não demonstraram a falha — em sistemas reais, a mitigação deve ser validada também com revisão de código e testes complementares.
