#!/usr/bin/env bash
# Compila a biblioteca e os benchmarks e executa um deles (ou os dois).
#
#   benchmarks/run.sh tempo   [processos=3] [n=1000] [warmup=200] [nChaves=300]
#   benchmarks/run.sh tamanho [amostras=200]
#   benchmarks/run.sh todos
#
# O benchmark de tempo roda em processos JVM independentes, um depois do outro, e o AgregaTempo
# junta as amostras. Os resultados vão para benchmarks/resultados/ (CSV brutos e resumidos,
# tabelas LaTeX e o registro do ambiente). Para medir tempo, feche outros programas e deixe o
# notebook na tomada: a variação de frequência da CPU aparece no desvio padrão.
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(dirname "$HERE")"
OUT="$HERE/resultados"
BUILD="$(mktemp -d)"
trap 'rm -rf "$BUILD"' EXIT

ALVO="${1:-todos}"
shift || true

cd "$ROOT"
mvn -q -B -DskipTests package
CP="target/classes:$(mvn -q dependency:build-classpath -Dmdep.outputFile=/dev/stdout)"

javac -cp "$CP" -d "$BUILD" "$HERE"/*.java

# Heap fixo para que o redimensionamento do heap não entre nas medições.
JAVA=(java -Xms1g -Xmx1g -cp "$CP:$BUILD")

tempo() {
    local processos="${1:-3}"
    shift || true
    mkdir -p "$OUT"
    rm -f "$OUT"/tempo-bruto-p*.csv "$OUT"/tempo-ambiente-p*.txt "$OUT"/tempo-bruto.csv "$OUT"/tempo-ambiente.txt
    for p in $(seq 1 "$processos"); do
        "${JAVA[@]}" BenchmarkTempo "$OUT" "$p" "$@"
    done
    java -cp "$BUILD" AgregaTempo "$OUT"
}

case "$ALVO" in
    tempo)   tempo "$@" ;;
    tamanho) "${JAVA[@]}" BenchmarkTamanho "$OUT" "$@" ;;
    todos)
        "${JAVA[@]}" BenchmarkTamanho "$OUT"
        tempo
        ;;
    *) echo "uso: $0 tempo|tamanho|todos [args]" >&2; exit 2 ;;
esac
