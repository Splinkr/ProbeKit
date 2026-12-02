#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

export PYTHONUTF8=1

PORT="${PROBEKIT_DEMO_PORT:-8005}"
OUT_DIR="demo_output"
XSS_BROWSER_MODE="${PROBEKIT_XSS_BROWSER:-auto}"
EVIDENCE_PROFILE="${PROBEKIT_EVIDENCE_PROFILE:-restricted}"
RUN_TESTS=0

for arg in "$@"; do
  case "$arg" in
    --com-testes)
      RUN_TESTS=1
      ;;
    --shareable)
      EVIDENCE_PROFILE="shareable"
      ;;
    -h|--help)
      cat <<'EOF'
Uso: bash scripts/demo_codespace.sh [opções]

Opções:
  --com-testes   Executa a suíte pytest ao final da demonstração
  --shareable    Usa o perfil anonimizado (padrão da CLI fora da demo)
  -h, --help     Exibe esta ajuda
EOF
      exit 0
      ;;
    *)
      echo "Erro: opção desconhecida '$arg'. Use --help." >&2
      exit 2
      ;;
  esac
done

pick_python() {
  if [[ -n "${PYTHON_BIN:-}" ]]; then
    printf '%s\n' "$PYTHON_BIN"
    return 0
  fi
  if [[ -x ".venv/bin/python" ]]; then
    printf '%s\n' ".venv/bin/python"
    return 0
  fi
  if [[ -x ".venv/Scripts/python.exe" ]]; then
    printf '%s\n' ".venv/Scripts/python.exe"
    return 0
  fi
  if command -v python3 >/dev/null 2>&1; then
    printf '%s\n' "python3"
    return 0
  fi
  if command -v python >/dev/null 2>&1; then
    printf '%s\n' "python"
    return 0
  fi
  echo "Erro: Python 3 não encontrado no ambiente." >&2
  return 1
}

PYTHON="$(pick_python)"

SERVER_PID=""
cleanup() {
  if [[ -n "$SERVER_PID" ]] && kill -0 "$SERVER_PID" 2>/dev/null; then
    kill "$SERVER_PID" 2>/dev/null || true
    wait "$SERVER_PID" 2>/dev/null || true
    echo "[cleanup] Servidor local (PID $SERVER_PID) encerrado."
  fi
}
trap cleanup EXIT INT TERM

rm -rf "$OUT_DIR"
mkdir -p "$OUT_DIR/discover" "$OUT_DIR/scan"

XSS_ARGS=()
case "$XSS_BROWSER_MODE" in
  on)
    XSS_ARGS=(--xss-browser)
    echo "[config] Confirmação XSS em navegador: forçada (--xss-browser)"
    ;;
  off)
    echo "[config] Confirmação XSS em navegador: desativada (modo estático)"
    ;;
  auto)
    if "$PYTHON" -c "import shutil; from scanner.xss_browser import browser_path; raise SystemExit(0 if (shutil.which('node') and browser_path()) else 1)" 2>/dev/null; then
      XSS_ARGS=(--xss-browser)
      echo "[config] Node + Edge/Chrome detectados: usando --xss-browser"
    else
      echo "[config] Node ou Edge/Chrome ausente: executando XSS sem --xss-browser (vulneráveis permanecem suspected)"
    fi
    ;;
  *)
    echo "Erro: PROBEKIT_XSS_BROWSER inválido ('$XSS_BROWSER_MODE'); use auto, on ou off." >&2
    exit 2
    ;;
esac

echo "[config] Perfil de evidência da demo: $EVIDENCE_PROFILE (padrão da CLI fora da demo: shareable)"
echo "============================================================"
echo "ProbeKit — Demonstração ao Vivo em 127.0.0.1:${PORT}"
echo "============================================================"

echo
echo "[1/6] Validando confinamento de escopo (bloqueio de alvo externo)..."
set +e
"$PYTHON" main.py http://example.com > "$OUT_DIR/scope-check.log" 2>&1
BLOCK_CODE=$?
set -e
if [[ "$BLOCK_CODE" -ne 2 ]]; then
  echo "Erro: esperado código 2 ao bloquear http://example.com, obtido $BLOCK_CODE." >&2
  cat "$OUT_DIR/scope-check.log" >&2 || true
  exit 1
fi
echo "Alvo externo (http://example.com) bloqueado antes de qualquer tráfego HTTP (código $BLOCK_CODE)."

echo
echo "[2/6] Subindo laboratório local (experiments.sqlite_control) e executando descoberta (discover)..."
"$PYTHON" -m experiments.sqlite_control --port "$PORT" > "$OUT_DIR/server.log" 2>&1 &
SERVER_PID=$!

READY=0
for _ in $(seq 1 60); do
  if ! kill -0 "$SERVER_PID" 2>/dev/null; then
    echo "Erro: o servidor local encerrou antes de ficar pronto." >&2
    cat "$OUT_DIR/server.log" >&2 || true
    exit 1
  fi
  if "$PYTHON" - "$PORT" <<'PY' 2>/dev/null
import sys, urllib.request
port = sys.argv[1]
opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
with opener.open(f"http://127.0.0.1:{port}/health", timeout=1) as resp:
    raise SystemExit(0 if resp.status == 200 else 1)
PY
  then
    READY=1
    break
  fi
  sleep 0.25
done

if [[ "$READY" -ne 1 ]]; then
  echo "Erro: timeout aguardando http://127.0.0.1:${PORT}/health" >&2
  cat "$OUT_DIR/server.log" >&2 || true
  exit 1
fi

echo "Servidor pronto em http://127.0.0.1:${PORT} (PID $SERVER_PID)."

"$PYTHON" main.py discover "http://127.0.0.1:${PORT}/probekit-lab" \
  --max-depth 2 \
  --max-pages 10 \
  --max-requests 10 \
  --evidence-profile "$EVIDENCE_PROFILE" \
  --output "$OUT_DIR/discover/discovery.json"

echo
echo "[3/6] Executando scan integrado (sqli + xss + exposure)..."
"$PYTHON" main.py scan "http://127.0.0.1:${PORT}/probekit-lab" \
  --modules sqli xss exposure \
  --exposure-profiles config backup \
  "${XSS_ARGS[@]}" \
  --max-requests 100 \
  --evidence-profile "$EVIDENCE_PROFILE" \
  --output "$OUT_DIR/scan/scan.json"

echo
echo "[4/6] Validando integridade criptográfica dos relatórios (verify-report)..."
"$PYTHON" main.py verify-report "$OUT_DIR/discover/discovery.json.manifest.json"
"$PYTHON" main.py verify-report "$OUT_DIR/scan/scan.json.manifest.json"

echo
echo "[5/6] Resumo didático para apresentação:"
"$PYTHON" - "$OUT_DIR/scan/scan.json" "$OUT_DIR/scan/findings.json" <<'PY'
from collections import Counter
import json
import sys

scan_path, findings_path = sys.argv[1], sys.argv[2]
with open(scan_path, encoding="utf-8") as fh:
    scan = json.load(fh)
with open(findings_path, encoding="utf-8") as fh:
    findings_doc = json.load(fh)

outcomes = ("confirmed", "suspected", "inconclusive", "not_detected", "reflected_safe")
results = [*scan.get("parameter_results", []), *scan.get("exposure_results", [])]

print("Comparação rota por rota (Vulnerável vs. Controle Seguro):")
for item in results:
    outcome = item["assessment"]["outcome"]
    target_label = item.get("url") or item.get("url_id") or "-"
    param_label = item.get("parameter") or item.get("parameter_id") or "-"
    print(f"  [{outcome:<14}] {item['module']:<8} | {target_label} | param={param_label}")

counts = Counter((item["module"], item["assessment"]["outcome"]) for item in results)
modules = list(dict.fromkeys([*scan.get("settings", {}).get("modules", []), *(item["module"] for item in results)]))

print(f"\nStatus da coleta: {scan.get('collection_status')} | Requisições usadas: {scan['summary']['requests_used']}")
header = f"{'Módulo':<10} " + " ".join(f"{o:>14}" for o in outcomes)
print(header)
print("-" * len(header))
for mod in modules:
    print(f"{mod:<10} " + " ".join(f"{counts[(mod, o)]:>14}" for o in outcomes))
print("-" * len(header))
print(f"{'TOTAL':<10} " + " ".join(f"{sum(counts[(m, o)] for m in modules):>14}" for o in outcomes))

print("\nAchados reportados em findings.json (confirmed / suspected):")
items = findings_doc.get("findings", [])
if not items:
    print("  Nenhum achado confirmado ou suspeito.")
else:
    for idx, item in enumerate(items, start=1):
        target_label = item.get("url") or item.get("url_id") or "-"
        param_label = item.get("parameter") or item.get("parameter_id") or "-"
        reqs = ",".join(str(r) for r in item.get("evidence_request_ids", []))
        print(
            f"  {idx}. [{item['status']}] {item['module']} ({item['vulnerability_type']}) "
            f"| alvo={target_label} | param={param_label} | confiança={item.get('confidence')} | reqs=[{reqs}]"
        )

profile = scan.get("evidence_profile", "shareable")
print(f"\nArtefatos gravados em: demo_output/ (perfil usado: {profile}; padrão da CLI: shareable)")
PY

if [[ "$RUN_TESTS" -eq 1 ]]; then
  echo
  echo "[6/6] Executando suíte de testes automatizados (pytest)..."
  case "$(uname -s)" in
    MINGW*|MSYS*|CYGWIN*)
      if [[ -x ".venv-evaluation/Scripts/python.exe" ]]; then
        ".venv-evaluation/Scripts/python.exe" -m pytest -q
      else
        "$PYTHON" -m pytest -q --ignore=tests/test_experimental_evaluation.py
      fi
      ;;
    *)
      "$PYTHON" -m pytest -q --ignore=tests/test_bootstrap_integrity.py --ignore=tests/test_experimental_evaluation.py
      ;;
  esac
else
  echo
  echo "[6/6] Testes automatizados pulados (passe --com-testes para executá-los também)."
fi
