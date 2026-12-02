# Roteiro da apresentação

Apresentação breve (~12 minutos, 10 slides) com demonstração ao vivo. Os números citados vêm de [Resultados experimentais](RESULTADOS_EXPERIMENTAIS.md) e [Comparação com outras ferramentas](COMPARACAO_FERRAMENTAS.md).

| # | Slide | Tempo | O que dizer e mostrar |
| --- | --- | ---: | --- |
| 1 | Problema | 0:45 | Scanners listam achados que exigem triagem; um "positivo" sem evidência perde credibilidade. Pergunta do trabalho: dá para um scanner dizer **o que provou e o que não pôde concluir**? |
| 2 | Propósito e diferencial | 1:00 | Cinco classes (`confirmed`, `suspected`, `inconclusive`, `not_detected`, `reflected_safe`); controles negativos; abstenção explícita; evidência com hash SHA-256; escopo loopback. O que **não** é: substituto de `sqlmap`/ZAP. |
| 3 | Arquitetura e salvaguardas | 1:00 | Figura 1 (`docs/figuras/fig1_arquitetura.png`); somente `GET`, sem redirecionamento, worker isolado com deadline, orçamento global e perfis `shareable`/`restricted` sem gravar corpos HTTP. |
| 4 | Modelo de detecção | 1:30 | Figura 2 (`docs/figuras/fig2_classificacao.png`); plano de sondas do SQLi (`samples + 8`: aspa, aspa escapada, controle literal, 2 pares booleanos, recuperação); critérios de cada módulo. |
| 5 | Demonstração ao vivo | 2:30 | Executar `bash scripts/demo_codespace.sh` (ou `Ctrl+Shift+B` no Codespaces) ou os 2 terminais PowerShell: mostrar bloqueio de `example.com`, `confirmed` na rota vulnerável vs. `not_detected`/`reflected_safe` nos controles seguros, e `verify-report`. **Plano B:** artefatos em `demo_output/` ou `reports/demo/`. |
| 6 | Resultados | 1:30 | Matriz principal: SQLi 18/18 e exposição 21/21 confirmados, 0 FP; XSS 9/9 com navegador (0/9 sem). Mostrar **também** as abstenções: S12/S13 inconclusivos, S14 e X06 suspeitos, Juice Shop automático 0 parâmetros vs. manual 3/3. |
| 7 | Impacto e mitigação | 1:15 | Tabela das 3 falhas (C/I/A, OWASP A03/A05); mitigação primária de cada uma; par vulnerável/seguro do laboratório (concatenação vs. *bindings*) como prova empírica ([Impacto e mitigação](IMPACTO_E_MITIGACAO.md)). |
| 8 | Detectabilidade (IDS) | 1:00 | Requisições convencionais **por escolha**; perfil do tráfego (`User-Agent: WebVulnScanner/0.2.0`, constantes `17`/`23`, marcador `WVX`); simulação das 8 regras em `experiments/ids/check_rules.py` (156/156 casadas, `or 1=1` = 0/156). |
| 9 | Comparação com ferramentas | 1:15 | Tabela qualitativa + heurística B (39/18/15/15 FP sobre a mesma evidência) + benchmark de 15 casos do ProbeKit (156 reqs com `--xss-browser`) e protocolo reproduzível para `sqlmap`/ZAP ([Comparação com outras ferramentas](COMPARACAO_FERRAMENTAS.md)). |
| 10 | Limites, evolução e conclusão | 1:00 | Limites (só `GET`, sem numérico/temporal/`UNION`, sem XSS armazenado/DOM); roadmap (POST/JSON, descoberta com JS, classificador estatístico); aprendizados e 579 testes automatizados. |

## Perguntas frequentes na arguição

- **Qual a utilidade, se existem `sqlmap` e ZAP?** Ensino e triagem local com evidência verificável e abstenção explícita; não pretende substituí-los ([Propósito e diferencial](PROPOSITO_E_DIFERENCIAL.md)).
- **Por que só requisições `GET` convencionais?** Escolha de projeto (segurança, auditabilidade, confinamento loopback), com custo de cobertura; o roadmap prevê `POST`, JSON e cabeçalhos. Além disso, torna o tráfego transparente para fins didáticos de IDS ([Detectabilidade e regras de IDS](DETECTABILIDADE_IDS.md)).
- **Qual o modelo de detecção e como evolui?** Detecção diferencial determinística com controles negativos e abstenção; evolução em curto, médio e longo prazo documentada em [Modelo de detecção](MODELO_DE_DETECCAO.md).
- **O que significa `not_detected`?** O plano executado não demonstrou a falha; **não** prova ausência de vulnerabilidade.
- **Por que 0 de 9 XSS sem navegador?** Sem prova de execução, a ferramenta se abstém em `suspected`; o replay isolado em navegador promove a `confirmed` apenas quando o callback realmente dispara.
- **Por que `X06` fica `suspected` mesmo sendo seguro?** Limitação declarada do detector estático (string JavaScript escapada dentro de `<script>`); o replay confirma que não executa, evitando falso `confirmed`.
- **É seguro executar?** Só aceita loopback, envia somente `GET`, bloqueia redirecionamentos, limita bytes e tempo por worker; testar sistemas de terceiros sem autorização é crime (Lei 12.737/2012).
