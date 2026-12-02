# Detectabilidade e regras de IDS

## 1. Motivação: requisições convencionais e visibilidade defensiva

O ProbeKit utiliza requisições HTTP `GET` convencionais. Essa característica traz duas implicações complementares, documentadas no projeto:

1. **Limitação de cobertura:** cobre apenas parâmetros `GET` (sem `POST`, corpo JSON, cabeçalhos customizados ou autenticação — ver [Modelo de detecção](MODELO_DE_DETECCAO.md#5-limitações-do-modelo-atual)).
2. **Detectabilidade defensiva:** o que um defensor (WAF/IDS) enxerga quando o ProbeKit executa.

## 2. Perfil de tráfego observado do ProbeKit

Para caracterizar o tráfego sem suposições, as 15 execuções de referência da comparação ([Comparação com outras ferramentas](COMPARACAO_FERRAMENTAS.md)) passaram por um proxy de registro em loopback (`experiments/comparison/logproxy.py`), totalizando **156 requisições**:

| Aspecto | Observado |
| --- | --- |
| Protocolo e método | HTTP/1.1, somente `GET`, biblioteca `requests`, sem redirecionamentos |
| `User-Agent` | `WebVulnScanner/0.2.0` em 156 de 156 requisições |
| Ritmo | Intervalo mínimo de `0,2 s` (~5 req/s); 10 requisições por parâmetro SQLi |
| Assinatura de SQLi | Aspa simples (`%27`) seguida de `AND` e comparação entre parênteses com constantes `17` e `23` (`...%27+AND+%2817%3D17%29+AND+%27%25%27+LIKE+%27%25`) |
| Assinatura de XSS | Marcador `WVX` + 24 hexadecimais + letra da sonda, e callback `globalThis.wvxss_<hex>` |
| Assinatura de exposição | Caminhos de controle `/.probekit-missing-<24 hex>-<arquivo>` e os 5 caminhos do catálogo |

## 3. Transparência como decisão de projeto

O ProbeKit **não** tenta se disfarçar. Ele se identifica no `User-Agent`, mantém ritmo previsível e marcadores explícitos, e não implementa técnicas de evasão (como fragmentação, *decoys* ou spoofing). A escolha é coerente com um scanner acadêmico restrito ao loopback: deve ser auditável e trivial de reconhecer em logs e IDS.

## 4. Regras de detecção (estilo Snort/Suricata) e verificação offline

A partir do tráfego registrado, foram escritas oito regras no estilo Snort/Suricata ([experiments/ids/probekit.rules](../experiments/ids/probekit.rules)). O script [experiments/ids/check_rules.py](../experiments/ids/check_rules.py) simula o casamento de conteúdo dessas regras sobre as 156 requisições capturadas do ProbeKit, um conjunto de tráfego legítimo sintético e um ataque clássico (`or 1=1`):

| Regra (`sid`) | Requisições do ProbeKit (156) | Tráfego legítimo (4) | Ataque clássico (2) |
| --- | ---: | ---: | ---: |
| `User-Agent: WebVulnScanner/` (`1000201`) | 156 | 0 | 0 |
| SQLi: aspa + `AND` + comparação (`1000202`) | 32 | 0 | 0 |
| SQLi: contexto `LIKE` (`1000203`) | 24 | 0 | 0 |
| XSS: callback `globalThis.wvxss_` (`1000204`) | 24 | 0 | 0 |
| XSS: marcador `WVX` (`1000205`) | 42 | 0 | 0 |
| Exposição: caminho `.probekit-missing` (`1000206`) | 8 | 0 | 0 |
| Exposição: arquivo sensível do catálogo (`1000207`) | 8 | 0 | 0 |
| Regra clássica (`or 1=1`, `1000001`) | **0** | 0 | 1 |

### Principais lições

1. **Assinaturas genéricas legadas falham:** a regra clássica `or 1=1` (`1000001`) não dispara em nenhuma das 156 requisições do ProbeKit (`0/156`), pois suas sondas usam condições booleanas distintas (`17=17`, `23=23`).
2. **Sensibilidade à codificação:** a regra `or 1=1` detecta o payload em texto claro no corpo `POST` (`1/2`), mas não quando chega URL-encoded (`or+1%3D1`), reforçando a importância de inspecionar buffers decodificados no IDS (`http.uri`).
3. **Específico da ferramenta vs. classe de ataque:** regras baseadas em `User-Agent` (`1000201`) ou marcadores (`WVX`, `wvxss_`) atingem 100% de cobertura sem falsos positivos sobre o ProbeKit, mas identificam *a ferramenta*; detectar a *classe* de ataque de forma genérica requer regras comportamentais/estruturais sujeitas a ajuste fino.

Para reproduzir a verificação offline das regras:

```powershell
.\.venv\Scripts\python.exe -m experiments.ids.check_rules
```

## 5. Procedimento opcional de validação em Suricata/Snort real

Como validação complementar em ambiente com Wireshark (Npcap Loopback Adapter no Windows, ou `lo` no Linux) e Suricata/Snort instalados:

1. Inicie o laboratório (`python -m experiments.sqlite_control --port 8005`) e capture o tráfego de loopback com o filtro `host 127.0.0.1 and port 8005`.
2. Gere o tráfego dos três módulos:
   ```powershell
   .\.venv\Scripts\python.exe main.py "http://127.0.0.1:8005/general/json/vulnerable?term=apple&lang=en" --module sqli --parameter term
   .\.venv\Scripts\python.exe main.py "http://127.0.0.1:8005/xss/html/raw?q=demo" --module xss
   .\.venv\Scripts\python.exe main.py http://127.0.0.1:8005/ --module exposure --exposure-profiles config backup
   ```
3. Salve a captura como `captura-probekit.pcapng` e execute o IDS com o arquivo de regras do projeto:
   ```bash
   suricata -c suricata.yaml -r captura-probekit.pcapng -S experiments/ids/probekit.rules -l logs-suricata
   # ou no Snort 3:
   snort -c snort.lua -R experiments/ids/probekit.rules -r captura-probekit.pcapng -A alert_fast
   ```
4. Confira `logs-suricata/fast.log` e `eve.json`: espera-se disparo da regra `1000201` (`User-Agent`) em todas as requisições do ProbeKit e nenhum disparo da regra `1000001` (`or 1=1`).
