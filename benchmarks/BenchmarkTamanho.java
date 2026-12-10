import com.pqc.hybrid.core.certificate.HybridSigner;
import com.pqc.hybrid.core.certificate.HybridX509CertificateBuilder;
import com.pqc.hybrid.core.config.ClassicalAlgorithm;
import com.pqc.hybrid.core.config.CryptographicProviderFactory;
import com.pqc.hybrid.core.config.HybridAlgorithmPair;
import com.pqc.hybrid.core.config.HybridCertificateConfig;
import com.pqc.hybrid.core.config.PQCAlgorithm;
import com.pqc.hybrid.core.keygen.HybridKeyGenerator;
import com.pqc.hybrid.core.keygen.HybridKeyPair;
import com.pqc.hybrid.core.util.export.CertificateExporter;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;

import java.io.IOException;
import java.io.PrintWriter;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * Benchmark 2: tamanho dos certificados, clássico versus híbrido.
 *
 * <p>Para cada par de algoritmos, monta uma cadeia raiz → intermediária → entidade final nos dois
 * modos e mede, em bytes:
 * <ul>
 *   <li>o certificado inteiro em DER e em PEM;</li>
 *   <li>as partes que o modo híbrido acrescenta: as extensões {@code subjectAltPublicKeyInfo}
 *       (2.5.29.72), {@code altSignatureAlgorithm} (2.5.29.73) e {@code altSignatureValue}
 *       (2.5.29.74), cada uma com seu cabeçalho ASN.1;</li>
 *   <li>a cadeia que um servidor TLS envia (entidade final + intermediária) e a cadeia completa,
 *       comparadas à janela inicial de congestionamento do TCP (10 segmentos de 1460 bytes,
 *       RFC 6928), acima da qual o envio da cadeia exige uma ida e volta a mais.</li>
 * </ul>
 * As assinaturas ECDSA em DER e o número de série aleatório variam em um ou dois bytes, por isso
 * cada certificado é emitido {@code amostras} vezes e são reportados média, mínimo e máximo.
 *
 * <p>Uso: {@code java BenchmarkTamanho <dir-saida> [amostras=200]}
 */
public final class BenchmarkTamanho {

    static final int JANELA_INICIAL_TCP = 10 * 1460;

    record Caso(String rotulo, ClassicalAlgorithm classico, PQCAlgorithm pqc) {
        HybridAlgorithmPair par() {
            return new HybridAlgorithmPair(classico, pqc);
        }
    }

    static final List<Caso> CASOS = List.of(
            new Caso("ECDSA P-256 + ML-DSA-44", ClassicalAlgorithm.ECDSA_P256, PQCAlgorithm.ML_DSA_44),
            new Caso("ECDSA P-384 + ML-DSA-65", ClassicalAlgorithm.ECDSA_P384, PQCAlgorithm.ML_DSA_65),
            new Caso("ECDSA P-521 + ML-DSA-87", ClassicalAlgorithm.ECDSA_P521, PQCAlgorithm.ML_DSA_87),
            new Caso("RSA-2048 + ML-DSA-44", ClassicalAlgorithm.RSA_2048, PQCAlgorithm.ML_DSA_44),
            new Caso("RSA-3072 + ML-DSA-65", ClassicalAlgorithm.RSA_3072, PQCAlgorithm.ML_DSA_65));

    static final String[] PAPEIS = {"raiz", "intermediaria", "folha"};

    /** Métricas por certificado, na ordem das colunas do CSV. */
    static final String[] METRICAS = {"der", "pem", "tbs", "spki_classica", "assinatura_classica",
            "ext_alt_spki", "ext_alt_alg", "ext_alt_assinatura"};

    /** Acumula média, mínimo e máximo de uma métrica. */
    static final class Estat {
        long soma, n, min = Long.MAX_VALUE, max = Long.MIN_VALUE;

        void add(long v) {
            soma += v;
            n++;
            min = Math.min(min, v);
            max = Math.max(max, v);
        }

        double media() {
            return n == 0 ? 0 : (double) soma / n;
        }
    }

    public static void main(String[] args) throws Exception {
        if (args.length < 1) {
            System.err.println("uso: BenchmarkTamanho <dir-saida> [amostras=200]");
            System.exit(2);
        }
        Path saida = Path.of(args[0]);
        int amostras = args.length > 1 ? Integer.parseInt(args[1]) : 200;
        Files.createDirectories(saida);
        Path exemplos = Files.createDirectories(saida.resolve("certificados-exemplo"));

        CryptographicProviderFactory.initialize();
        Ambiente.gravar(saida.resolve("tamanho-ambiente.txt"), "amostras=" + amostras);

        // chave: par|modo|papel|metrica  (papel inclui "cadeia_tls" e "cadeia_completa")
        Map<String, Estat> estat = new LinkedHashMap<>();

        for (Caso caso : CASOS) {
            System.out.printf("[%s] %d amostras%n", caso.rotulo(), amostras);
            HybridKeyPair kRaiz = HybridKeyGenerator.generate(caso.par());
            HybridKeyPair kInter = HybridKeyGenerator.generate(caso.par());
            HybridKeyPair kFolha = HybridKeyGenerator.generate(caso.par());

            for (String modo : new String[] {"classico", "hibrido"}) {
                boolean hib = modo.equals("hibrido");
                for (int s = 0; s < amostras; s++) {
                    X509Certificate raiz = emitir(cfgRaiz(), kRaiz, kRaiz, null, hib);
                    X509Certificate inter = emitir(cfgInter(), kInter, kRaiz, raiz, hib);
                    X509Certificate folha = emitir(cfgFolha(), kFolha, kInter, inter, hib);
                    X509Certificate[] certs = {raiz, inter, folha};

                    for (int p = 0; p < 3; p++) {
                        long[] m = medir(certs[p]);
                        for (int k = 0; k < METRICAS.length; k++) {
                            estat.computeIfAbsent(chave(caso, modo, PAPEIS[p], METRICAS[k]), x -> new Estat()).add(m[k]);
                        }
                    }
                    long tls = folha.getEncoded().length + inter.getEncoded().length;
                    estat.computeIfAbsent(chave(caso, modo, "cadeia_tls", "der"), x -> new Estat()).add(tls);
                    estat.computeIfAbsent(chave(caso, modo, "cadeia_completa", "der"), x -> new Estat())
                            .add(tls + raiz.getEncoded().length);

                    if (s == 0) {
                        String base = slug(caso.rotulo()) + "-" + modo;
                        for (int p = 0; p < 3; p++) {
                            CertificateExporter.writePEM(certs[p], exemplos.resolve(base + "-" + PAPEIS[p] + ".pem"));
                        }
                    }
                }
            }
        }

        gravarCsv(saida.resolve("tamanho-resumo.csv"), estat);
        gravarTabelaLatex(saida.resolve("tamanho-tabela.tex"), estat, amostras);
        imprimir(estat);
        System.out.println("Resultados em " + saida.toAbsolutePath());
    }

    // ------------------------------------------------------------------ emissão

    static HybridCertificateConfig cfgRaiz() {
        return HybridCertificateConfig.builder().withSubjectDN("CN=TCC Root CA,O=TCC,C=BR")
                .asCertificateAuthority(true).withValidityDays(3650).build();
    }

    static HybridCertificateConfig cfgInter() {
        return HybridCertificateConfig.builder().withSubjectDN("CN=TCC Issuing CA,O=TCC,C=BR")
                .withPathLenConstraint(0).withValidityDays(1825).build();
    }

    static HybridCertificateConfig cfgFolha() {
        return HybridCertificateConfig.builder().withSubjectDN("CN=servidor.exemplo.com.br,O=TCC,C=BR")
                .withSubjectAltNames(List.of("servidor.exemplo.com.br")).withValidityDays(365).build();
    }

    static X509Certificate emitir(HybridCertificateConfig cfg, HybridKeyPair sujeito, HybridKeyPair emissor,
                                  X509Certificate certEmissor, boolean hibrido) throws Exception {
        ContentSigner classico = new JcaContentSignerBuilder(
                ClassicalAlgorithm.getSignatureAlgorithmForKey(emissor.classicalPublicKey()))
                .setProvider("BC").build(emissor.classicalPrivateKey());
        HybridSigner assinador = hibrido
                ? HybridSigner.of(classico, new JcaContentSignerBuilder(emissor.pqcAlgorithm())
                        .setProvider("BC").build(emissor.pqcPrivateKey()))
                : HybridSigner.classicalOnly(classico);
        return HybridX509CertificateBuilder.build(cfg, sujeito.classicalPublicKey(),
                hibrido ? sujeito.pqcPublicKey() : null, assinador, certEmissor);
    }

    // ------------------------------------------------------------------ medição

    static long[] medir(X509Certificate cert) throws Exception {
        X509CertificateHolder h = new X509CertificateHolder(cert.getEncoded());
        return new long[] {
                cert.getEncoded().length,
                CertificateExporter.toPEM(cert).getBytes(StandardCharsets.US_ASCII).length,
                cert.getTBSCertificate().length,
                h.getSubjectPublicKeyInfo().getEncoded().length,
                cert.getSignature().length,
                tamanhoExtensao(h, Extension.subjectAltPublicKeyInfo),
                tamanhoExtensao(h, Extension.altSignatureAlgorithm),
                tamanhoExtensao(h, Extension.altSignatureValue)};
    }

    /** Tamanho da extensão codificada (OID, criticidade e valor), ou 0 se ausente. */
    static long tamanhoExtensao(X509CertificateHolder h, ASN1ObjectIdentifier oid) throws IOException {
        Extension e = h.getExtension(oid);
        return e == null ? 0 : e.getEncoded().length;
    }

    // ------------------------------------------------------------------ saída

    static String chave(Caso c, String modo, String papel, String metrica) {
        return c.rotulo() + "|" + modo + "|" + papel + "|" + metrica;
    }

    static double media(Map<String, Estat> e, Caso c, String modo, String papel, String metrica) {
        Estat s = e.get(chave(c, modo, papel, metrica));
        return s == null ? 0 : s.media();
    }

    static void gravarCsv(Path arquivo, Map<String, Estat> estat) throws IOException {
        try (PrintWriter w = new PrintWriter(Files.newBufferedWriter(arquivo, StandardCharsets.UTF_8))) {
            w.println("par,modo,certificado,metrica,media_bytes,min_bytes,max_bytes,amostras");
            for (Map.Entry<String, Estat> en : estat.entrySet()) {
                String[] k = en.getKey().split("\\|");
                Estat s = en.getValue();
                w.printf(Locale.ROOT, "\"%s\",%s,%s,%s,%.1f,%d,%d,%d%n", k[0], k[1], k[2], k[3],
                        s.media(), s.min, s.max, s.n);
            }
        }
    }

    static void gravarTabelaLatex(Path arquivo, Map<String, Estat> e, int amostras) throws IOException {
        StringBuilder sb = new StringBuilder();

        // Tabela 1: tamanho de cada certificado, clássico x híbrido.
        sb.append("\\begin{table}[H]\n\\centering\n")
          .append("\\caption{Tamanho dos certificados em DER (bytes, média de ").append(amostras).append(" emissões)}\n")
          .append("\\label{tab:res:tamanho-certificados}\n")
          .append("\\begin{tabular}{llrrr}\n\\toprule\n")
          .append("\\textbf{Par} & \\textbf{Certificado} & \\textbf{Clássico} & \\textbf{Híbrido} & \\textbf{Razão} \\\\\n\\midrule\n");
        for (Caso c : CASOS) {
            for (String papel : PAPEIS) {
                double cl = media(e, c, "classico", papel, "der");
                double hi = media(e, c, "hibrido", papel, "der");
                sb.append(String.format(Locale.ROOT, "%s & %s & %.0f & %.0f & %.1f$\\times$ \\\\%n",
                        papel.equals("raiz") ? c.rotulo() : "", nomePapel(papel), cl, hi, hi / cl));
            }
            if (c != CASOS.get(CASOS.size() - 1)) sb.append("\\midrule\n");
        }
        sb.append("\\bottomrule\n\\end{tabular}\n\\fonte{Elaborado pelo autor}\n\\end{table}\n\n");

        // Tabela 2: composição do acréscimo no certificado de entidade final híbrido.
        sb.append("\\begin{table}[H]\n\\centering\n")
          .append("\\caption{Composição do certificado de entidade final híbrido (bytes)}\n")
          .append("\\label{tab:res:tamanho-composicao}\n")
          .append("\\begin{tabular}{lrrrrr}\n\\toprule\n")
          .append("\\textbf{Par} & \\textbf{Chave clássica} & \\textbf{Assin. clássica} & ")
          .append("\\texttt{altSPKI} & \\texttt{altSigAlg} & \\texttt{altSigValue} \\\\\n\\midrule\n");
        for (Caso c : CASOS) {
            sb.append(String.format(Locale.ROOT, "%s & %.0f & %.0f & %.0f & %.0f & %.0f \\\\%n", c.rotulo(),
                    media(e, c, "hibrido", "folha", "spki_classica"),
                    media(e, c, "hibrido", "folha", "assinatura_classica"),
                    media(e, c, "hibrido", "folha", "ext_alt_spki"),
                    media(e, c, "hibrido", "folha", "ext_alt_alg"),
                    media(e, c, "hibrido", "folha", "ext_alt_assinatura")));
        }
        sb.append("\\bottomrule\n\\end{tabular}\n\\fonte{Elaborado pelo autor}\n\\end{table}\n\n");

        // Tabela 3: cadeia enviada no TLS x janela inicial do TCP.
        sb.append("\\begin{table}[H]\n\\centering\n")
          .append("\\caption{Cadeia enviada pelo servidor TLS (entidade final + intermediária, bytes)}\n")
          .append("\\label{tab:res:tamanho-cadeia}\n")
          .append("\\begin{tabular}{lrrr}\n\\toprule\n")
          .append("\\textbf{Par} & \\textbf{Clássico} & \\textbf{Híbrido} & \\textbf{Híbrido / janela inicial} \\\\\n\\midrule\n");
        for (Caso c : CASOS) {
            double cl = media(e, c, "classico", "cadeia_tls", "der");
            double hi = media(e, c, "hibrido", "cadeia_tls", "der");
            sb.append(String.format(Locale.ROOT, "%s & %.0f & %.0f & %.0f\\%% \\\\%n", c.rotulo(), cl, hi,
                    100.0 * hi / JANELA_INICIAL_TCP));
        }
        sb.append("\\bottomrule\n\\end{tabular}\n")
          .append("\\fonte{Elaborado pelo autor. Janela inicial: 10 segmentos de 1460 bytes (RFC 6928).}\n\\end{table}\n");

        Files.writeString(arquivo, sb.toString(), StandardCharsets.UTF_8);
    }

    static String nomePapel(String papel) {
        return switch (papel) {
            case "raiz" -> "Raiz";
            case "intermediaria" -> "Intermediária";
            default -> "Entidade final";
        };
    }

    static void imprimir(Map<String, Estat> e) {
        System.out.println();
        System.out.printf("%-26s %-15s %10s %10s %8s%n", "par", "certificado", "clássico", "híbrido", "razão");
        for (Caso c : CASOS) {
            List<String> papeis = new ArrayList<>(List.of(PAPEIS));
            papeis.add("cadeia_tls");
            papeis.add("cadeia_completa");
            for (String p : papeis) {
                double cl = media(e, c, "classico", p, "der");
                double hi = media(e, c, "hibrido", p, "der");
                System.out.printf(Locale.ROOT, "%-26s %-15s %10.0f %10.0f %7.1fx%n", c.rotulo(), p, cl, hi, hi / cl);
            }
        }
        System.out.println();
    }

    static String slug(String s) {
        return s.toLowerCase(Locale.ROOT).replaceAll("[^a-z0-9]+", "-").replaceAll("(^-|-$)", "");
    }
}
