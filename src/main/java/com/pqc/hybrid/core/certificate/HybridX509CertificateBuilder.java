package com.pqc.hybrid.core.certificate;

import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.BasicConstraints;
import org.bouncycastle.asn1.x509.ExtendedKeyUsage;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.GeneralName;
import org.bouncycastle.asn1.x509.GeneralNames;
import org.bouncycastle.asn1.x509.KeyPurposeId;
import org.bouncycastle.asn1.x509.KeyUsage;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cert.X509v3CertificateBuilder;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509ExtensionUtils;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.operator.ContentSigner;

import com.pqc.hybrid.core.config.CryptographicProviderFactory;
import com.pqc.hybrid.core.config.HybridCertificateConfig;
import com.pqc.hybrid.core.keygen.HybridKeyPair;
import com.pqc.hybrid.core.exception.CertificateException;

import java.math.BigInteger;
import java.security.PublicKey;
import java.security.cert.X509Certificate;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Date;
import java.util.List;
import java.util.Objects;
import java.util.logging.Logger;

/**
 * Creates hybrid X.509 certificates. Each certificate has a normal classical signature plus a
 * post-quantum (ML-DSA) signature, which is stored in three extensions together with the
 * subject's ML-DSA public key (the "Catalyst" format from X.509 2019).
 *
 * <p>There are two ways to use it:
 * <ul>
 *   <li><b>With a key pair in memory</b> (the easy way):
 *       {@code new HybridX509CertificateBuilder(config, keyPair).build()}.</li>
 *   <li><b>With keys stored elsewhere</b> (HSM, token, KMS): call the static
 *       {@link #build(HybridCertificateConfig, PublicKey, PublicKey, HybridSigner, X509Certificate)}
 *       with the subject's public keys and a {@link HybridSigner}. The private keys never
 *       have to be loaded here. The first way just ends up calling this one.</li>
 * </ul>
 *
 * <p>Certificates are self-signed unless you give an issuer, either with
 * {@link #withIssuer(HybridKeyPair, X509Certificate)} or as the last argument of the static
 * {@code build}. Then the issuer's keys sign, and the subject's public keys go in the certificate.
 */
public final class HybridX509CertificateBuilder {

    private static final Logger logger = Logger.getLogger(HybridX509CertificateBuilder.class.getName());

    private final HybridCertificateConfig config;
    private final HybridKeyPair keyPair;
    private boolean includePQCExtensions = true;

    private HybridKeyPair issuerKeyPair;        // null => self-signed (signed with subject's keys)
    private X509Certificate issuerCertificate;  // null => self-signed (issuer DN from config)

    public HybridX509CertificateBuilder(HybridCertificateConfig config, HybridKeyPair keyPair) {
        this.config = Objects.requireNonNull(config, "Config cannot be null");
        this.keyPair = Objects.requireNonNull(keyPair, "Key pair cannot be null");
    }

    public HybridX509CertificateBuilder withPQCExtensions(boolean include) {
        this.includePQCExtensions = include;
        return this;
    }

    /**
     * Has a CA sign the certificate instead of self-signing it.
     *
     * @param issuerKeyPair     the CA's keys, used to sign
     * @param issuerCertificate the CA's certificate, used for the issuer name
     */
    public HybridX509CertificateBuilder withIssuer(HybridKeyPair issuerKeyPair, X509Certificate issuerCertificate) {
        this.issuerKeyPair = Objects.requireNonNull(issuerKeyPair, "Issuer key pair cannot be null");
        this.issuerCertificate = Objects.requireNonNull(issuerCertificate, "Issuer certificate cannot be null");
        return this;
    }

    /**
     * Creates the certificate. It is signed with the issuer's keys if {@link #withIssuer} was
     * called, otherwise with the subject's own keys (self-signed).
     */
    public X509Certificate build() throws CertificateException {
        HybridKeyPair signingKeyPair = (issuerKeyPair != null) ? issuerKeyPair : keyPair;

        HybridSigner signer;
        try {
            signer = HybridSigner.fromKeyPair(signingKeyPair, includePQCExtensions);
        } catch (Exception e) {
            throw new CertificateException("Failed to build hybrid X509 certificate", e);
        }

        return build(
                config,
                keyPair.classicalPublicKey(),
                includePQCExtensions ? keyPair.pqcPublicKey() : null,
                signer,
                issuerCertificate);
    }

    /**
     * Creates a certificate from the subject's public keys and a {@link HybridSigner}. No private
     * key is needed here, so the signer can be backed by an HSM, a token, a KMS or plain keys.
     *
     * <p>BouncyCastle does the actual hybrid signing. The post-quantum extensions are non-critical
     * unless the config says otherwise, so old software can still accept the certificate by its
     * classical signature.
     *
     * @param config                    names, validity, serial number, extra names, CA settings
     * @param subjectClassicalPublicKey the subject's classical public key
     * @param subjectPqcPublicKey       the subject's ML-DSA public key; may be null only when the
     *                                  signer has no ML-DSA half
     * @param issuerSigner              signs the certificate; without an ML-DSA half the result
     *                                  is a classical-only certificate
     * @param issuerCertificate         the issuer's certificate, or null for a self-signed one
     * @throws CertificateException if the certificate can't be built or signed
     */
    public static X509Certificate build(
            HybridCertificateConfig config,
            PublicKey subjectClassicalPublicKey,
            PublicKey subjectPqcPublicKey,
            HybridSigner issuerSigner,
            X509Certificate issuerCertificate) throws CertificateException {

        Objects.requireNonNull(config, "Config cannot be null");
        Objects.requireNonNull(subjectClassicalPublicKey, "Subject classical public key cannot be null");
        Objects.requireNonNull(issuerSigner, "Issuer signer cannot be null");

        boolean includePQCExtensions = issuerSigner.hasPqc();
        if (includePQCExtensions) {
            Objects.requireNonNull(subjectPqcPublicKey,
                    "Subject PQC public key cannot be null when a PQC signer is provided");
        }

        try {
            CryptographicProviderFactory.initialize();

            X500Name issuer = resolveIssuerName(config, issuerCertificate);
            X500Name subject = new X500Name(config.getSubjectDN());

            BigInteger serialNumber = config.getSerialNumber();
            Instant now = Instant.now();
            Date notBefore = Date.from(now);
            Date notAfter = Date.from(now.plus(config.getValidityDays(), ChronoUnit.DAYS));

            JcaX509v3CertificateBuilder certBuilder = new JcaX509v3CertificateBuilder(
                    issuer, serialNumber, notBefore, notAfter, subject,
                    subjectClassicalPublicKey);

            addExtensions(certBuilder, config, subjectClassicalPublicKey, issuerCertificate);

            X509CertificateHolder holder;
            if (includePQCExtensions) {
                SubjectPublicKeyInfo pqcSPKI = SubjectPublicKeyInfo.getInstance(
                        subjectPqcPublicKey.getEncoded());
                certBuilder.addExtension(Extension.subjectAltPublicKeyInfo, false, pqcSPKI);

                // Criticality of altSignatureAlgorithm (2.5.29.73) / altSignatureValue (2.5.29.74)
                // is a migration-phase trade-off (RFC 5280 §4.2). Default is non-critical, so a
                // legacy verifier ignores the hybrid extensions and still accepts the certificate by
                // its classical signature (backward-compatible). See
                // HybridCertificateConfig#isAltSignatureExtensionsCritical().
                boolean altCritical = config.isAltSignatureExtensionsCritical();
                holder = certBuilder.build(issuerSigner.classical(), altCritical, issuerSigner.pqc());
                logger.fine("Issued hybrid certificate for " + config.getSubjectDN()
                        + " (issuer: " + issuer + ")");
            } else {
                holder = certBuilder.build(issuerSigner.classical());
            }

            return new JcaX509CertificateConverter()
                    .setProvider("BC")
                    .getCertificate(holder);

        } catch (CertificateException e) {
            throw e;
        } catch (Exception e) {
            throw new CertificateException("Failed to build hybrid X509 certificate", e);
        }
    }

    private static X500Name resolveIssuerName(HybridCertificateConfig config, X509Certificate issuerCertificate) {
        if (issuerCertificate != null) {
            return X500Name.getInstance(issuerCertificate.getSubjectX500Principal().getEncoded());
        }
        return new X500Name(config.getIssuerDN());
    }

    private static void addExtensions(X509v3CertificateBuilder certBuilder,
                                      HybridCertificateConfig config,
                                      PublicKey subjectClassicalPublicKey,
                                      X509Certificate issuerCertificate) throws Exception {
        JcaX509ExtensionUtils extUtils = new JcaX509ExtensionUtils();

        // Subject Key Identifier (from the subject's classical public key).
        certBuilder.addExtension(Extension.subjectKeyIdentifier, false,
                extUtils.createSubjectKeyIdentifier(subjectClassicalPublicKey));

        // Authority Key Identifier (issuer's, or self when self-signed).
        if (issuerCertificate != null) {
            certBuilder.addExtension(Extension.authorityKeyIdentifier, false,
                    extUtils.createAuthorityKeyIdentifier(issuerCertificate));
        } else {
            certBuilder.addExtension(Extension.authorityKeyIdentifier, false,
                    extUtils.createAuthorityKeyIdentifier(subjectClassicalPublicKey));
        }

        boolean isCA = config.isCertificateAuthority();

        // Key Usage.
        int keyUsageBits = isCA
                ? (KeyUsage.digitalSignature | KeyUsage.keyCertSign | KeyUsage.cRLSign)
                : (KeyUsage.digitalSignature | KeyUsage.nonRepudiation);
        certBuilder.addExtension(Extension.keyUsage, true, new KeyUsage(keyUsageBits));

        // Basic Constraints.
        BasicConstraints basicConstraints;
        if (isCA) {
            basicConstraints = (config.getPathLenConstraint() >= 0)
                    ? new BasicConstraints(config.getPathLenConstraint())
                    : new BasicConstraints(true);
        } else {
            basicConstraints = new BasicConstraints(false);
        }
        certBuilder.addExtension(Extension.basicConstraints, true, basicConstraints);

        // Extended Key Usage only for end-entity (leaf) certificates.
        if (!isCA) {
            certBuilder.addExtension(Extension.extendedKeyUsage, false, new ExtendedKeyUsage(new KeyPurposeId[] {
                    KeyPurposeId.id_kp_serverAuth,
                    KeyPurposeId.id_kp_clientAuth
            }));
        }

        // Subject Alternative Name (DNS names and IP addresses).
        List<String> sans = config.getSubjectAltNames();
        if (sans != null && !sans.isEmpty()) {
            List<GeneralName> names = new ArrayList<>(sans.size());
            for (String san : sans) {
                int tag = looksLikeIpAddress(san) ? GeneralName.iPAddress : GeneralName.dNSName;
                names.add(new GeneralName(tag, san));
            }
            certBuilder.addExtension(Extension.subjectAlternativeName, false,
                    new GeneralNames(names.toArray(new GeneralName[0])));
        }

        logger.fine("Added X.509v3 extensions (CA=" + isCA + ", SANs=" + (sans == null ? 0 : sans.size()) + ")");
    }

    private static boolean looksLikeIpAddress(String value) {
        // IPv4 dotted-quad or anything containing ':' (IPv6).
        return value.matches("^\\d{1,3}(\\.\\d{1,3}){3}$") || value.contains(":");
    }

    public static HybridX509CertificateBuilder builder(HybridCertificateConfig config, HybridKeyPair keyPair) {
        return new HybridX509CertificateBuilder(config, keyPair);
    }
}
