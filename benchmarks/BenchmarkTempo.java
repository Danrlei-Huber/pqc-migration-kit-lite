import com.pqc.hybrid.core.certificate.HybridCertificateValidator;
import com.pqc.hybrid.core.certificate.HybridSigner;
import com.pqc.hybrid.core.certificate.HybridX509CertificateBuilder;
import com.pqc.hybrid.core.certificate.ValidationPolicy;
import com.pqc.hybrid.core.config.ClassicalAlgorithm;
import com.pqc.hybrid.core.config.CryptographicProviderFactory;
import com.pqc.hybrid.core.config.HybridAlgorithmPair;
import com.pqc.hybrid.core.config.HybridCertificateConfig;
import com.pqc.hybrid.core.config.PQCAlgorithm;
import com.pqc.hybrid.core.keygen.HybridKeyGenerator;
import com.pqc.hybrid.core.keygen.HybridKeyPair;
import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;

import java.io.PrintWriter;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.cert.CertPath;
import java.security.cert.CertPathValidator;
import java.security.cert.CertificateFactory;
import java.security.cert.PKIXParameters;
import java.security.cert.TrustAnchor;
import java.security.cert.X509Certificate;
import java.util.List;
import java.util.Locale;
import java.util.Set;

/**
 * Benchmark 1: tempo de emissão, validação e geração de chaves, clássico versus híbrido.
 *
 * <p>Um processo JVM mede, para cada par de algoritmos:
 * <ul>
 *   <li><b>emissao</b>: uma AC emite um certificado de entidade final. Cobre o que a AC faz por
 *       certificado: montar a configuração (número de série aleatório), criar os assinadores e
 *       montar e assinar o certificado. Os dois modos percorrem o mesmo
 *       {@link HybridX509CertificateBuilder#build}; o clássico só não tem o assinador ML-DSA.</li>
 *   <li><b>validacao</b>: uma parte confiante valida a cadeia raiz → intermediária → folha.
 *       Clássico: {@code CertPathValidator} PKIX do Java (provedor BC, sem revogação), o que uma
 *       parte confiante faz hoje. Híbrido: {@code HybridCertificateValidator.validateHybridChain}
 *       com {@code ValidationPolicy.strict()}, que faz a mesma validação PKIX e verifica a
 *       assinatura ML-DSA de cada elo.</li>
 *   <li><b>chaves</b>: geração do par de chaves do sujeito (clássico versus clássico + ML-DSA).</li>
 * </ul>
 * As medições dos dois modos são intercaladas e a ordem alterna a cada iteração, para que
 * aquecimento, coleta de lixo e variação de frequência da CPU afetem os dois modos igualmente.
 *
 * <p>O {@code run.sh} executa este programa em vários processos independentes e depois chama
 * {@code AgregaTempo}, que junta as amostras e calcula as estatísticas.
 *
 * <p>Uso: {@code java BenchmarkTempo <dir-saida> <processo> [n=1000] [warmup=200] [nChaves=300]}
 */
public final class BenchmarkTempo {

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

    /** Uma operação medida nos dois modos. Retorna a duração em nanossegundos. */
    interface Operacao {
        long medir(boolean hibrido) throws Exception;
    }

    /** Evita que o JIT descarte o resultado das operações medidas. */
    static long sink;

    public static void main(String[] args) throws Exception {
        if (args.length < 2) {
            System.err.println("uso: BenchmarkTempo <dir-saida> <processo> [n=1000] [warmup=200] [nChaves=300]");
            System.exit(2);
        }
        Path saida = Path.of(args[0]);
        int processo = Integer.parseInt(args[1]);
        int n = args.length > 2 ? Integer.parseInt(args[2]) : 1000;
        int warmup = args.length > 3 ? Integer.parseInt(args[3]) : 200;
        int nChaves = args.length > 4 ? Integer.parseInt(args[4]) : 300;
        Files.createDirectories(saida);

        CryptographicProviderFactory.initialize();
        Ambiente.gravar(saida.resolve("tempo-ambiente-p" + processo + ".txt"),
                "processo=" + processo + ", n=" + n + ", warmup=" + warmup + ", nChaves=" + nChaves);

        Path bruto = saida.resolve("tempo-bruto-p" + processo + ".csv");
        try (PrintWriter w = new PrintWriter(Files.newBufferedWriter(bruto, StandardCharsets.UTF_8))) {
            w.println("operacao,par,modo,processo,iteracao,nanossegundos");
            for (Caso caso : CASOS) {
                Cenario c = new Cenario(caso);
                medir(w, processo, "emissao", caso, n, warmup, c::emitir);
                medir(w, processo, "validacao", caso, n, warmup, c::validar);
                medir(w, processo, "chaves", caso, nChaves, Math.min(warmup, nChaves), h -> gerarChaves(caso, h));
            }
        }
        System.out.println("Processo " + processo + " concluído: " + bruto.toAbsolutePath() + " (sink=" + sink + ")");
    }

    static void medir(PrintWriter w, int processo, String operacao, Caso caso, int n, int warmup, Operacao op)
            throws Exception {
        System.out.printf("[p%d] [%s] %s: warmup=%d, n=%d%n", processo, caso.rotulo(), operacao, warmup, n);
        long[] classico = new long[n];
        long[] hibrido = new long[n];
        for (int i = -warmup; i < n; i++) {
            long a, b;
            if ((i & 1) == 0) {
                a = op.medir(false);
                b = op.medir(true);
            } else {
                b = op.medir(true);
                a = op.medir(false);
            }
            if (i >= 0) {
                classico[i] = a;
                hibrido[i] = b;
            }
        }
        for (int i = 0; i < n; i++) {
            w.printf(Locale.ROOT, "%s,\"%s\",classico,%d,%d,%d%n", operacao, caso.rotulo(), processo, i, classico[i]);
        }
        for (int i = 0; i < n; i++) {
            w.printf(Locale.ROOT, "%s,\"%s\",hibrido,%d,%d,%d%n", operacao, caso.rotulo(), processo, i, hibrido[i]);
        }
    }

    /** Chaves e cadeias de um par, criadas uma vez e reutilizadas em todas as medições. */
    static final class Cenario {
        final HybridKeyPair raiz, inter, folha;
        final X509Certificate raizClassica, raizHibrida, interClassica, interHibrida;
        final List<X509Certificate> cadeiaClassica, cadeiaHibrida;

        Cenario(Caso caso) throws Exception {
            raiz = HybridKeyGenerator.generate(caso.par());
            inter = HybridKeyGenerator.generate(caso.par());
            folha = HybridKeyGenerator.generate(caso.par());

            HybridCertificateConfig cfgRaiz = HybridCertificateConfig.builder()
                    .withSubjectDN("CN=Benchmark Root,O=TCC,C=BR").asCertificateAuthority(true)
                    .withValidityDays(3650).build();
            HybridCertificateConfig cfgInter = HybridCertificateConfig.builder()
                    .withSubjectDN("CN=Benchmark Issuing CA,O=TCC,C=BR").withPathLenConstraint(0)
                    .withValidityDays(1825).build();

            raizClassica = emitirCom(cfgRaiz, raiz, raiz, null, false);
            raizHibrida = emitirCom(cfgRaiz, raiz, raiz, null, true);
            interClassica = emitirCom(cfgInter, inter, raiz, raizClassica, false);
            interHibrida = emitirCom(cfgInter, inter, raiz, raizHibrida, true);
            cadeiaClassica = List.of(emitirCom(cfgFolha(), folha, inter, interClassica, false), interClassica, raizClassica);
            cadeiaHibrida = List.of(emitirCom(cfgFolha(), folha, inter, interHibrida, true), interHibrida, raizHibrida);

            // Confere, fora da medição, que as duas cadeias são aceitas.
            validarClassica(cadeiaClassica);
            if (!HybridCertificateValidator.validateHybridChain(cadeiaHibrida, ValidationPolicy.strict()).accepted()) {
                throw new IllegalStateException("cadeia híbrida rejeitada: " + caso.rotulo());
            }
        }

        /** A intermediária emite um certificado de entidade final. */
        long emitir(boolean hibrido) throws Exception {
            long t0 = System.nanoTime();
            X509Certificate cert = emitirCom(cfgFolha(), folha, inter, hibrido ? interHibrida : interClassica, hibrido);
            long dt = System.nanoTime() - t0;
            sink += System.identityHashCode(cert);
            return dt;
        }

        long validar(boolean hibrido) throws Exception {
            long t0 = System.nanoTime();
            if (hibrido) {
                if (!HybridCertificateValidator.validateHybridChain(cadeiaHibrida, ValidationPolicy.strict()).accepted()) {
                    throw new IllegalStateException("cadeia híbrida rejeitada");
                }
            } else {
                validarClassica(cadeiaClassica);
            }
            return System.nanoTime() - t0;
        }
    }

    static HybridCertificateConfig cfgFolha() {
        return HybridCertificateConfig.builder()
                .withSubjectDN("CN=servidor.exemplo.com.br,O=TCC,C=BR")
                .withSubjectAltNames(List.of("servidor.exemplo.com.br"))
                .withValidityDays(365)
                .build();
    }

    static X509Certificate emitirCom(HybridCertificateConfig cfg, HybridKeyPair sujeito, HybridKeyPair emissor,
                                     X509Certificate certEmissor, boolean hibrido) throws Exception {
        HybridSigner assinador = hibrido
                ? HybridSigner.of(assinadorClassico(emissor), assinadorPqc(emissor))
                : HybridSigner.classicalOnly(assinadorClassico(emissor));
        return HybridX509CertificateBuilder.build(cfg, sujeito.classicalPublicKey(),
                hibrido ? sujeito.pqcPublicKey() : null, assinador, certEmissor);
    }

    /**
     * Validação PKIX clássica, com a mesma configuração que a biblioteca usa na dimensão clássica
     * (provedor BC, revogação desligada), mas sem o verificador das extensões Catalyst.
     */
    static void validarClassica(List<X509Certificate> cadeia) throws Exception {
        X509Certificate raiz = cadeia.get(cadeia.size() - 1);
        CertificateFactory cf = CertificateFactory.getInstance("X.509", "BC");
        CertPath caminho = cf.generateCertPath(cadeia.subList(0, cadeia.size() - 1));
        PKIXParameters params = new PKIXParameters(Set.of(new TrustAnchor(raiz, null)));
        params.setRevocationEnabled(false);
        sink += System.identityHashCode(CertPathValidator.getInstance("PKIX", "BC").validate(caminho, params));
    }

    static long gerarChaves(Caso caso, boolean hibrido) {
        long t0 = System.nanoTime();
        Object kp = hibrido ? HybridKeyGenerator.generate(caso.par())
                : (Object) HybridKeyGenerator.generateClassicalKeyPair(caso.classico());
        long dt = System.nanoTime() - t0;
        sink += System.identityHashCode(kp);
        return dt;
    }

    /** Igual a {@code HybridSigner.fromKeyPair}, que é privado ao pacote. */
    static ContentSigner assinadorClassico(HybridKeyPair kp) throws Exception {
        return new JcaContentSignerBuilder(ClassicalAlgorithm.getSignatureAlgorithmForKey(kp.classicalPublicKey()))
                .setProvider("BC").build(kp.classicalPrivateKey());
    }

    static ContentSigner assinadorPqc(HybridKeyPair kp) throws Exception {
        return new JcaContentSignerBuilder(kp.pqcAlgorithm()).setProvider("BC").build(kp.pqcPrivateKey());
    }
}
