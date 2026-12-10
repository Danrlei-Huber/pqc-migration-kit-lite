import com.pqc.hybrid.core.config.CryptographicProviderFactory;

import java.io.IOException;
import java.lang.management.ManagementFactory;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.OffsetDateTime;
import java.util.List;

/** Registra o ambiente de execução, para que os resultados possam ser reproduzidos e citados. */
final class Ambiente {

    private Ambiente() {
    }

    static void gravar(Path arquivo, String parametros) throws IOException {
        Runtime rt = Runtime.getRuntime();
        String texto = String.join("\n",
                "data: " + OffsetDateTime.now(),
                "parametros: " + parametros,
                "java: " + System.getProperty("java.version") + " (" + System.getProperty("java.vm.name") + " "
                        + System.getProperty("java.vm.version") + ")",
                "jvm args: " + ManagementFactory.getRuntimeMXBean().getInputArguments(),
                "so: " + System.getProperty("os.name") + " " + System.getProperty("os.version") + " "
                        + System.getProperty("os.arch"),
                "cpu: " + cpu(),
                "nucleos logicos: " + rt.availableProcessors(),
                "heap max: " + (rt.maxMemory() / (1024 * 1024)) + " MiB",
                "provedor: " + CryptographicProviderFactory.getProvider().getName() + " "
                        + CryptographicProviderFactory.getProvider().getVersionStr(),
                "");
        Files.writeString(arquivo, texto, StandardCharsets.UTF_8);
        System.out.print(texto);
    }

    private static String cpu() {
        try {
            List<String> linhas = Files.readAllLines(Path.of("/proc/cpuinfo"));
            for (String l : linhas) {
                if (l.startsWith("model name")) {
                    return l.substring(l.indexOf(':') + 1).trim();
                }
            }
        } catch (IOException | RuntimeException ignored) {
            // fora do Linux: segue sem o modelo
        }
        return System.getProperty("os.arch");
    }
}
