import java.io.IOException;
import java.io.PrintWriter;
import java.nio.charset.StandardCharsets;
import java.nio.file.DirectoryStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.TreeMap;

/**
 * Junta as amostras dos processos de {@code BenchmarkTempo} ({@code tempo-bruto-p*.csv}) e calcula,
 * para cada operação, par e modo:
 * <ul>
 *   <li>média, desvio padrão amostral, IC 95% da média, mediana, p95, mínimo e máximo de todas as
 *       amostras juntas;</li>
 *   <li>a média de cada processo e a maior diferença entre essas médias, em porcentagem da média
 *       geral, que indica se o resultado se repete entre execuções independentes da JVM.</li>
 * </ul>
 * Grava {@code tempo-resumo.csv} e {@code tempo-tabela.tex}.
 *
 * <p>Uso: {@code java AgregaTempo <dir-resultados>}
 */
public final class AgregaTempo {

    static final String[] OPERACOES = {"emissao", "validacao", "chaves"};

    record Resumo(String operacao, String par, String modo, int n, int processos, double mediaMs, double dpMs,
                  double ic95Ms, double medianaMs, double p95Ms, double minMs, double maxMs,
                  double[] mediasProcessoMs, double dispersaoProcessosPct) {
    }

    public static void main(String[] args) throws IOException {
        Path dir = Path.of(args.length > 0 ? args[0] : "benchmarks/resultados");

        // operacao|par|modo -> processo -> amostras (ns)
        Map<String, Map<Integer, List<Long>>> dados = new LinkedHashMap<>();
        int arquivos = 0;
        try (DirectoryStream<Path> ds = Files.newDirectoryStream(dir, "tempo-bruto-p*.csv")) {
            List<Path> ordenados = new ArrayList<>();
            ds.forEach(ordenados::add);
            ordenados.sort(null);
            for (Path p : ordenados) {
                arquivos++;
                List<String> linhas = Files.readAllLines(p, StandardCharsets.UTF_8);
                for (String l : linhas.subList(1, linhas.size())) {
                    String[] c = l.split(",");
                    String chave = c[0] + "|" + c[1].replace("\"", "") + "|" + c[2];
                    dados.computeIfAbsent(chave, k -> new TreeMap<>())
                            .computeIfAbsent(Integer.parseInt(c[3]), k -> new ArrayList<>())
                            .add(Long.parseLong(c[5]));
                }
            }
        }
        if (arquivos == 0) {
            throw new IllegalStateException("nenhum tempo-bruto-p*.csv em " + dir.toAbsolutePath());
        }

        List<Resumo> resumos = new ArrayList<>();
        for (Map.Entry<String, Map<Integer, List<Long>>> e : dados.entrySet()) {
            String[] k = e.getKey().split("\\|");
            resumos.add(resumir(k[0], k[1], k[2], e.getValue()));
        }

        gravarCsv(dir.resolve("tempo-resumo.csv"), resumos);
        gravarLatex(dir.resolve("tempo-tabela.tex"), resumos);
        imprimir(resumos);
        System.out.println(arquivos + " processos agregados em " + dir.toAbsolutePath());
    }

    static Resumo resumir(String operacao, String par, String modo, Map<Integer, List<Long>> porProcesso) {
        List<Long> todas = new ArrayList<>();
        double[] medias = new double[porProcesso.size()];
        int i = 0;
        for (List<Long> amostras : porProcesso.values()) {
            todas.addAll(amostras);
            medias[i++] = amostras.stream().mapToLong(Long::longValue).average().orElse(0) / 1e6;
        }
        long[] ns = todas.stream().mapToLong(Long::longValue).toArray();
        int n = ns.length;
        double media = Arrays.stream(ns).average().orElse(0);
        double q = 0;
        for (long v : ns) q += (v - media) * (v - media);
        double dp = n > 1 ? Math.sqrt(q / (n - 1)) : 0;
        Arrays.sort(ns);
        double min = Arrays.stream(medias).min().orElse(0);
        double max = Arrays.stream(medias).max().orElse(0);
        double ms = 1e6;
        return new Resumo(operacao, par, modo, n, porProcesso.size(), media / ms, dp / ms,
                1.96 * dp / Math.sqrt(n) / ms, percentil(ns, 50) / ms, percentil(ns, 95) / ms,
                ns[0] / ms, ns[n - 1] / ms, medias, 100.0 * (max - min) / (media / ms));
    }

    /** Percentil por interpolação linear entre as posições vizinhas. */
    static double percentil(long[] ordenado, double p) {
        double pos = (p / 100.0) * (ordenado.length - 1);
        int lo = (int) Math.floor(pos);
        int hi = (int) Math.ceil(pos);
        return ordenado[lo] + (ordenado[hi] - ordenado[lo]) * (pos - lo);
    }

    static Resumo par(List<Resumo> rs, String operacao, String par, String modo) {
        for (Resumo r : rs) {
            if (r.operacao().equals(operacao) && r.par().equals(par) && r.modo().equals(modo)) return r;
        }
        throw new IllegalStateException("sem dados: " + operacao + " " + par + " " + modo);
    }

    static List<String> pares(List<Resumo> rs) {
        List<String> out = new ArrayList<>();
        for (Resumo r : rs) if (!out.contains(r.par())) out.add(r.par());
        return out;
    }

    static void gravarCsv(Path arquivo, List<Resumo> rs) throws IOException {
        try (PrintWriter w = new PrintWriter(Files.newBufferedWriter(arquivo, StandardCharsets.UTF_8))) {
            w.println("operacao,par,modo,n,processos,media_ms,desvio_padrao_ms,ic95_ms,mediana_ms,p95_ms,min_ms,max_ms,"
                    + "medias_por_processo_ms,dispersao_entre_processos_pct,razao_hibrido_classico");
            for (Resumo r : rs) {
                StringBuilder medias = new StringBuilder();
                for (double m : r.mediasProcessoMs()) {
                    if (medias.length() > 0) medias.append(';');
                    medias.append(String.format(Locale.ROOT, "%.6f", m));
                }
                String razao = r.modo().equals("hibrido")
                        ? String.format(Locale.ROOT, "%.4f",
                                r.mediaMs() / par(rs, r.operacao(), r.par(), "classico").mediaMs())
                        : "";
                w.printf(Locale.ROOT, "%s,\"%s\",%s,%d,%d,%.6f,%.6f,%.6f,%.6f,%.6f,%.6f,%.6f,%s,%.2f,%s%n",
                        r.operacao(), r.par(), r.modo(), r.n(), r.processos(), r.mediaMs(), r.dpMs(), r.ic95Ms(),
                        r.medianaMs(), r.p95Ms(), r.minMs(), r.maxMs(), medias, r.dispersaoProcessosPct(), razao);
            }
        }
    }

    static void gravarLatex(Path arquivo, List<Resumo> rs) throws IOException {
        StringBuilder sb = new StringBuilder();
        Map<String, String[]> meta = Map.of(
                "emissao", new String[] {"Tempo de emissão de um certificado de entidade final", "tab:res:tempo-emissao"},
                "validacao", new String[] {"Tempo de validação da cadeia raiz, intermediária e entidade final", "tab:res:tempo-validacao"},
                "chaves", new String[] {"Tempo de geração do par de chaves do sujeito", "tab:res:tempo-chaves"});
        for (String op : OPERACOES) {
            boolean tem = rs.stream().anyMatch(r -> r.operacao().equals(op));
            if (!tem) continue;
            Resumo qualquer = rs.stream().filter(r -> r.operacao().equals(op)).findFirst().orElseThrow();
            boolean lento = op.equals("chaves");
            String fmt = lento ? "%.1f" : "%.3f";
            sb.append("\\begin{table}[H]\n\\centering\n\\caption{").append(meta.get(op)[0])
              .append(" (ms, ").append(qualquer.n()).append(" execuções em ").append(qualquer.processos())
              .append(" processos)}\n\\label{").append(meta.get(op)[1]).append("}\n")
              .append("\\begin{tabular}{lrrrrr}\n\\toprule\n")
              .append("\\textbf{Par} & \\multicolumn{2}{c}{\\textbf{Clássico}} & \\multicolumn{2}{c}{\\textbf{Híbrido}} & \\textbf{Razão} \\\\\n")
              .append(" & média & d.p. & média & d.p. & \\\\\n\\midrule\n");
            for (String p : pares(rs)) {
                Resumo c = par(rs, op, p, "classico"), h = par(rs, op, p, "hibrido");
                sb.append(latexPar(p)).append(" & ")
                  .append(num(fmt, c.mediaMs())).append(" & ").append(num(fmt, c.dpMs())).append(" & ")
                  .append(num(fmt, h.mediaMs())).append(" & ").append(num(fmt, h.dpMs())).append(" & ")
                  .append(num("%.2f", h.mediaMs() / c.mediaMs())).append("$\\times$ \\\\\n");
            }
            sb.append("\\bottomrule\n\\end{tabular}\n\\fonte{Elaborado pelo autor}\n\\end{table}\n\n");
        }
        Files.writeString(arquivo, sb.toString(), StandardCharsets.UTF_8);
    }

    /** Número com vírgula decimal, como no texto do TCC. */
    static String num(String fmt, double v) {
        return String.format(Locale.ROOT, fmt, v).replace('.', ',');
    }

    static String latexPar(String par) {
        return par.replace("ECDSA", "\\gls{ecdsa}").replace("RSA", "\\gls{rsa}").replace("ML-DSA", "\\gls{mldsa}");
    }

    static void imprimir(List<Resumo> rs) {
        System.out.printf("%n%-9s %-25s %-8s %6s %10s %10s %10s %10s %8s%n", "operação", "par", "modo", "n",
                "média ms", "d.p. ms", "mediana", "p95", "disp.%");
        for (Resumo r : rs) {
            System.out.printf(Locale.ROOT, "%-9s %-25s %-8s %6d %10.3f %10.3f %10.3f %10.3f %8.1f%n", r.operacao(),
                    r.par(), r.modo(), r.n(), r.mediaMs(), r.dpMs(), r.medianaMs(), r.p95Ms(), r.dispersaoProcessosPct());
        }
        System.out.println();
    }
}
