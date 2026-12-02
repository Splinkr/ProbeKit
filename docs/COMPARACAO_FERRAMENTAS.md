# Comparação com outras ferramentas

## 1. Comparação qualitativa

A tabela compara o ProbeKit com ferramentas consolidadas de segurança web (`sqlmap` e OWASP ZAP) e com a heurística simples (B) usada como linha de base na avaliação experimental.

| Aspecto | ProbeKit | sqlmap | OWASP ZAP | Heurística B (linha de base) |
| --- | --- | --- | --- | --- |
| Objetivo | Classificar com evidência e abstenção; didático, em loopback | Detectar e explorar SQLi automaticamente | Plataforma completa de teste web: proxy, descoberta e varredura passiva/ativa | Referência de comparação (não é ferramenta) |
| Falhas cobertas | SQLi textual, XSS refletido e exposição de 5 caminhos | SQLi | Amplo espectro (OWASP Top 10, incluindo SQLi e XSS) | Qualquer mudança na resposta HTTP |
| Entradas | Parâmetros `GET` | `GET`, `POST`, cookies e cabeçalhos | Requisições rastreadas/interceptadas em vários métodos | `GET` |
| Técnicas de SQLi | Booleana e erro SQL diferencial, com controles negativos | Booleana cega, temporal, por erro, `UNION`, empilhada e *out-of-band* | Regras de varredura ativa | Não se aplica |
| Extração de dados | Não, por projeto | Sim, quando configurado (enumeração e *dump*) | Não é o foco | Não |
| Autenticação e sessão | Não | Cookies e cabeçalhos | Contextos, usuários e sessões | Não |
| Saída | 5 classes, critérios (`checks`) e limitações por alvo | Parâmetro injetável, técnica e *payload* | Alertas com nível de risco e confiança | Positivo ou negativo, sem confirmação |
| Abstenção explícita | Sim (`suspected`, `inconclusive`) | Não como classe dedicada | Níveis de confiança, sem classe dedicada de abstenção | Não |
| Escopo e segurança | Somente loopback, por construção | Sem restrição de alvo; exige autorização | Sem restrição de alvo; exige autorização | Não se aplica |
| Custo em requisições | Fixo: 10 por parâmetro SQLi/XSS, 4 por arquivo | Varia conforme `--level` e `--risk` | Varia conforme a política e *spider* | Nenhuma extra (reaproveita a evidência coletada) |

Para uma análise detalhada incluindo Nikto e Burp Suite, consulte também [Comparativo e limitações](COMPARATIVO_E_LIMITACOES.md).

## 2. Comparação empírica realizada: ProbeKit contra heurística simples

A campanha experimental ([Resultados experimentais](RESULTADOS_EXPERIMENTAIS.md)) comparou o ProbeKit (A) com uma heurística simples (B) que marca como positivo qualquer desvio de status, tamanho ou hash bruto em relação à primeira referência, sobre exatamente a mesma evidência coletada:

| Grupo | Acertos A | FP A | FN A | Suspeitos ou inconclusivos A | Acertos B | FP B | FN B |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Exposição, principal | 75 | 0 | 0 | 0 | 36 | 39 | 0 |
| SQLi, principal | 36 | 0 | 0 | 0 | 18 | 18 | 0 |
| XSS com navegador, principal | 24 | 0 | 0 | 3 | 12 | 15 | 0 |
| XSS estático, principal | 15 | 0 | 0 | 12 | 12 | 15 | 0 |

![Falsos positivos na mesma evidência: ProbeKit contra a heurística B](figuras/fig3_comparacao.png)

A heurística não perde vulnerabilidades (`FN = 0`), mas gera falsos positivos na maioria dos controles seguros (39 em Exposição, 18 em SQLi e 15 em cada condição de XSS). O ProbeKit produziu **zero falsos positivos confirmados**, ao custo de manter abstenções (`suspected`) nos casos difíceis (como `X06` e XSS sem navegador).

## 3. Benchmark controlado de 15 casos: resultados medidos do ProbeKit

Para viabilizar a comparação direta com ferramentas externas sobre os mesmos alvos do laboratório, foi executado um conjunto controlado de **15 casos** (8 SQLi, 6 XSS e 1 exposição com 4 arquivos) com o script [experiments/comparison/run_probekit_cases.py](../experiments/comparison/run_probekit_cases.py) e confirmação em navegador (`--xss-browser`).

* **Ambiente da medição:** Windows, Python 3.13.9, Requests 2.34.2, Node.js 24.19.0 e Microsoft Edge 158.0.4370.33.
* **Resultado:** todos os **15 casos** concluíram com código de saída `0`, totalizando **156 requisições `GET`**. `X01`, `X03` e `X05` foram confirmados via replay no navegador (`confirmed`), e `X06` (JavaScript escapado em `<script>`) permaneceu `suspected`, conforme limitação documentada do detector.
* **Arquivo de evidência:** [probekit_resultados_com_navegador.csv](evidencias/comparacao/probekit_resultados_com_navegador.csv).

| Caso | Descrição | Gabarito | Resultado ProbeKit | Requisições |
| --- | --- | --- | --- | ---: |
| `S01` | JSON, `LIKE` | vulnerável | `confirmed` | 10 |
| `S02` | JSON, parametrizado | seguro | `not_detected` | 10 |
| `S03` | HTML, `LIKE` | vulnerável | `confirmed` | 10 |
| `S04` | HTML, parametrizado | seguro | `not_detected` | 10 |
| `S05` | texto, `LIKE` | vulnerável | `confirmed` | 10 |
| `S06` | texto, parametrizado | seguro | `not_detected` | 10 |
| `S07` | igualdade entre aspas | vulnerável | `confirmed` | 10 |
| `S08` | igualdade, parametrizado | seguro | `not_detected` | 10 |
| `X01` | texto HTML sem escape | vulnerável | `confirmed` | 10 |
| `X02` | texto HTML escapado | seguro | `reflected_safe` | 10 |
| `X03` | atributo sem escape | vulnerável | `confirmed` | 10 |
| `X04` | atributo escapado | seguro | `reflected_safe` | 10 |
| `X05` | script sem escape | vulnerável | `confirmed` | 10 |
| `X06` | script escapado | seguro | `suspected` | 10 |
| `E01` | raiz: `.env` e `backup.sql` expostos; `config.ini` e `.bak` não | 2 vulneráveis, 2 seguros | `confirmed` (2 `confirmed`, 2 `not_detected`) | 16 |

## 4. Protocolo reproduzível para benchmark com `sqlmap` e `OWASP ZAP`

O repositório fornece toda a instrumentação em loopback para executar a mesma bateria com `sqlmap` e `OWASP ZAP` usando o proxy contador de requisições ([experiments/comparison/logproxy.py](../experiments/comparison/logproxy.py)) e o sumarizador ([experiments/comparison/summarize_log.py](../experiments/comparison/summarize_log.py)):

1. **Suba o laboratório controlado** na porta `8005`:
   ```powershell
   .\.venv\Scripts\python.exe -m experiments.sqlite_control --port 8005
   ```
2. **Reproduza os 15 casos do ProbeKit** (gera CSV em `reports/comparacao/probekit/probekit_resultados.csv`):
   ```powershell
   .\.venv\Scripts\python.exe -m experiments.comparison.run_probekit_cases --xss-browser
   ```
3. **Execute o `sqlmap` (casos `S01` a `S08`, apenas detecção)** através do proxy na porta `8006`:
   ```powershell
   # Terminal A (proxy registrando o caso)
   .\.venv\Scripts\python.exe -m experiments.comparison.logproxy --listen 8006 --upstream http://127.0.0.1:8005 --log reports/comparacao/sqlmap/S01.jsonl

   # Terminal B (sqlmap sem --dump)
   sqlmap -u "http://127.0.0.1:8006/general/json/vulnerable?term=apple&lang=en" -p term --batch --flush-session --dbms=SQLite > reports/comparacao/sqlmap/S01-padrao.txt
   ```
   Ao encerrar cada caso, contabilize as requisições com `.\.venv\Scripts\python.exe -m experiments.comparison.summarize_log reports/comparacao/sqlmap/S01.jsonl`. Repita com `--level 5 --risk 3` para comparar custo e agressividade.

   | Casos | Caminho (porta `8006`) | Parâmetro (`-p`) |
   | --- | --- | --- |
   | `S01`, `S02` | `/general/json/vulnerable` e `/general/json/safe` com `?term=apple&lang=en` | `term` |
   | `S03`, `S04` | `/general/html/vulnerable` e `/general/html/safe` com `?search=apple&lang=en` | `search` |
   | `S05`, `S06` | `/general/text/vulnerable` e `/general/text/safe` com `?keyword=apple&lang=en` | `keyword` |
   | `S07`, `S08` | `/general/quoted/vulnerable` e `/general/quoted/safe` com `?item=Apple+Demo` | `item` |

4. **Execute o `OWASP ZAP`** apontando a varredura rápida para o proxy na porta `8006` (`http://127.0.0.1:8006/`):
   ```powershell
   zap.bat -cmd -quickurl "http://127.0.0.1:8006/" -quickout reports\comparacao\zap\zap-lab.json -quickprogress
   ```
5. **Consolide os resultados** usando a planilha modelo [comparacao_template.csv](evidencias/comparacao/comparacao_template.csv), comparando acertos, falsos positivos/negativos, custo em requisições e tratamento de abstenções (`X06`, instabilidade e página de erro).
