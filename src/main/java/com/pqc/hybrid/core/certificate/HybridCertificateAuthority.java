package com.pqc.hybrid.core.certificate;

import com.pqc.hybrid.core.config.HybridCertificateConfig;
import com.pqc.hybrid.core.exception.CertificateException;
import com.pqc.hybrid.core.keygen.HybridKeyPair;

import java.security.cert.X509Certificate;
import java.util.Objects;

/**
 * A hybrid CA: its key pair plus its certificate. Every certificate it issues is signed with
 * both of its keys, the classical one and the ML-DSA one.
 *
 * <p>Example: a root, an intermediate CA and an end certificate.
 * <pre>{@code
 * var root  = HybridCertificateAuthority.createRoot(rootConfig, rootKeys);   // self-signed CA
 * var inter = new HybridCertificateAuthority(interKeys,
 *                 root.issueCertificate(interConfig, interKeys));            // sub-CA
 * X509Certificate leaf = inter.issueCertificate(leafConfig, leafKeys);       // end-entity
 * }</pre>
 */
public final class HybridCertificateAuthority {

    private final HybridKeyPair caKeyPair;
    private final X509Certificate caCertificate;

    /** Creates a CA from keys and a certificate you already have. */
    public HybridCertificateAuthority(HybridKeyPair caKeyPair, X509Certificate caCertificate) {
        this.caKeyPair = Objects.requireNonNull(caKeyPair, "CA key pair cannot be null");
        this.caCertificate = Objects.requireNonNull(caCertificate, "CA certificate cannot be null");
    }

    /**
     * Creates a new root CA with a self-signed certificate. Remember to mark the config as a CA
     * with {@link HybridCertificateConfig.Builder#asCertificateAuthority(boolean)}.
     *
     * @throws CertificateException if the root certificate can't be created
     */
    public static HybridCertificateAuthority createRoot(HybridCertificateConfig caConfig,
                                                        HybridKeyPair caKeyPair) throws CertificateException {
        Objects.requireNonNull(caConfig, "CA config cannot be null");
        Objects.requireNonNull(caKeyPair, "CA key pair cannot be null");

        X509Certificate rootCertificate =
                new HybridX509CertificateBuilder(caConfig, caKeyPair).build();
        return new HybridCertificateAuthority(caKeyPair, rootCertificate);
    }

    /**
     * Issues a certificate signed with both of this CA's keys. Only the subject's public keys are
     * used.
     *
     * @throws CertificateException if the certificate can't be created
     */
    public X509Certificate issueCertificate(HybridCertificateConfig subjectConfig,
                                            HybridKeyPair subjectKeyPair) throws CertificateException {
        Objects.requireNonNull(subjectConfig, "Subject config cannot be null");
        Objects.requireNonNull(subjectKeyPair, "Subject key pair cannot be null");

        return new HybridX509CertificateBuilder(subjectConfig, subjectKeyPair)
                .withIssuer(caKeyPair, caCertificate)
                .build();
    }

    /** This CA's certificate. */
    public X509Certificate getCertificate() {
        return caCertificate;
    }

    /** This CA's key pair. */
    public HybridKeyPair getKeyPair() {
        return caKeyPair;
    }
}
