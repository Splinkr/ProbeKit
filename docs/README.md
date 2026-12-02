# Índice da documentação — ProbeKit

## Para avaliação do projeto

- [Propósito e diferencial](PROPOSITO_E_DIFERENCIAL.md): por que o ProbeKit existe, o que não é e seus diferenciais frente a scanners comuns.
- [Arquitetura](ARQUITETURA.md): organização de `main.py` e `scanner/`, worker com deadline, orçamento global e perfis de privacidade (`shareable` / `restricted`).
- [Modelo de detecção e evolução](MODELO_DE_DETECCAO.md): critérios determinísticos de SQLi, XSS refletido e exposição de arquivos, limitações e roadmap.
- [Resultados experimentais](RESULTADOS_EXPERIMENTAIS.md) e [protocolo experimental](AVALIACAO_EXPERIMENTAL.md): campanha formal de 165 execuções com pacote selado em [evidencias/fase3/](evidencias/fase3/README.md).
- [Impacto e mitigação](IMPACTO_E_MITIGACAO.md): consequências potenciais das três classes de falha e medidas de correção.
- [Detectabilidade e regras de IDS](DETECTABILIDADE_IDS.md): perfil de tráfego do ProbeKit, transparência por projeto e verificação de regras Snort/Suricata.
- [Comparação com sqlmap e ZAP](COMPARACAO_FERRAMENTAS.md) e [comparativo e limitações](COMPARATIVO_E_LIMITACOES.md): comparação qualitativa, benchmark de 15 casos e limites técnicos.

## Demonstração, apresentação e testes

- [Demonstração prática](DEMONSTRACAO.md): roteiro rápido no GitHub Codespaces (`Ctrl+Shift+B`) e passo a passo no Windows PowerShell.
- [Roteiro da apresentação](ROTEIRO_APRESENTACAO.md): estrutura sugerida para apresentação e respostas às perguntas frequentes.
- [Suíte de testes automatizados](TESTES.md): organização dos **579 testes** em `tests/` e instruções de execução.
