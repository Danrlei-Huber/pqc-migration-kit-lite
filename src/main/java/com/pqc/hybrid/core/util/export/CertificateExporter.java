package com.pqc.hybrid.core.util.export;

import org.bouncycastle.openssl.jcajce.JcaPEMWriter;

import java.io.IOException;
import java.io.StringWriter;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.cert.CertificateEncodingException;
import java.security.cert.X509Certificate;

/**
 * Saves certificates, CSRs and keys as PEM (text) or DER (binary).
 *
 * <pre>{@code
 * CertificateExporter.writePEM(certificate, Path.of("hybrid-cert.pem"));
 * CertificateExporter.writeDER(certificate, Path.of("hybrid-cert.der"));
 * String csrPem = CertificateExporter.toPEM(csr);
 * }</pre>
 */
public final class CertificateExporter {

    private CertificateExporter() {
        throw new AssertionError("Cannot instantiate CertificateExporter");
    }

    /**
     * Turns a certificate, CSR, public key or anything else {@link JcaPEMWriter} understands into
     * PEM text.
     */
    public static String toPEM(Object object) {
        StringWriter out = new StringWriter();
        try (JcaPEMWriter pem = new JcaPEMWriter(out)) {
            pem.writeObject(object);
        } catch (IOException e) {
            throw new UncheckedIOException("Failed to PEM-encode " + object.getClass().getSimpleName(), e);
        }
        return out.toString();
    }

    /** Saves the object to a file as PEM. */
    public static void writePEM(Object object, Path path) throws IOException {
        Files.writeString(path, toPEM(object), StandardCharsets.US_ASCII);
    }

    /** Saves the certificate to a file as DER. */
    public static void writeDER(X509Certificate certificate, Path path) throws IOException {
        try {
            Files.write(path, certificate.getEncoded());
        } catch (CertificateEncodingException e) {
            throw new IOException("Failed to DER-encode certificate", e);
        }
    }
}
