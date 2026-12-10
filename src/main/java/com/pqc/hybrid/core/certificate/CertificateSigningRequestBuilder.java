package com.pqc.hybrid.core.certificate;

import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.bouncycastle.pkcs.PKCS10CertificationRequest;
import org.bouncycastle.pkcs.jcajce.JcaPKCS10CertificationRequestBuilder;
import org.bouncycastle.operator.ContentSigner;

import com.pqc.hybrid.core.config.CryptographicProviderFactory;
import com.pqc.hybrid.core.keygen.HybridKeyPair;
import com.pqc.hybrid.core.exception.CertificateException;

import java.security.PublicKey;
import java.util.Objects;
import java.util.logging.Logger;

/**
 * Creates hybrid certificate signing requests (PKCS#10 CSRs). A CSR holds both public keys and
 * is signed with both private keys, so a CA has everything it needs to issue a hybrid
 * certificate from it. BouncyCastle does the actual signing.
 *
 * <p>Like {@link HybridX509CertificateBuilder}, it works with a key pair in memory
 * ({@code new CertificateSigningRequestBuilder(dn, keyPair).build()}) or, through the static
 * {@link #build(String, PublicKey, PublicKey, HybridSigner)}, with keys kept in an HSM, a token
 * or a KMS.
 */
public final class CertificateSigningRequestBuilder {

    private static final Logger logger = Logger.getLogger(CertificateSigningRequestBuilder.class.getName());

    private final String subjectDN;
    private final HybridKeyPair keyPair;

    public CertificateSigningRequestBuilder(String subjectDN, HybridKeyPair keyPair) {
        this.subjectDN = Objects.requireNonNull(subjectDN, "Subject DN cannot be null");
        this.keyPair = Objects.requireNonNull(keyPair, "Key pair cannot be null");
    }

    /**
     * Creates the CSR, signed with both keys of the key pair.
     *
     * @throws CertificateException if the CSR can't be created
     */
    public PKCS10CertificationRequest build() throws CertificateException {
        HybridSigner signer;
        try {
            signer = HybridSigner.fromKeyPair(keyPair, true);
        } catch (Exception e) {
            throw new CertificateException("Failed to build hybrid PKCS#10 CSR", e);
        }

        return build(subjectDN, keyPair.classicalPublicKey(), keyPair.pqcPublicKey(), signer);
    }

    /**
     * Creates a CSR from the subject's public keys and a {@link HybridSigner}. No private key is
     * needed here. If the signer has no ML-DSA half, the CSR is classical-only.
     *
     * @param subjectDN                 who the certificate will be for
     * @param subjectClassicalPublicKey the subject's classical public key
     * @param subjectPqcPublicKey       the subject's ML-DSA public key; may be null only when the
     *                                  signer has no ML-DSA half
     * @param signer                    signs the CSR with the subject's private keys
     * @throws CertificateException if the CSR can't be created
     */
    public static PKCS10CertificationRequest build(
            String subjectDN,
            PublicKey subjectClassicalPublicKey,
            PublicKey subjectPqcPublicKey,
            HybridSigner signer) throws CertificateException {

        Objects.requireNonNull(subjectDN, "Subject DN cannot be null");
        Objects.requireNonNull(subjectClassicalPublicKey, "Subject classical public key cannot be null");
        Objects.requireNonNull(signer, "Signer cannot be null");

        boolean includePQC = signer.hasPqc();
        if (includePQC) {
            Objects.requireNonNull(subjectPqcPublicKey,
                    "Subject PQC public key cannot be null when a PQC signer is provided");
        }

        try {
            CryptographicProviderFactory.initialize();

            X500Name subject = new X500Name(subjectDN);
            JcaPKCS10CertificationRequestBuilder csrBuilder =
                    new JcaPKCS10CertificationRequestBuilder(subject, subjectClassicalPublicKey);

            PKCS10CertificationRequest csr;
            if (includePQC) {
                SubjectPublicKeyInfo pqcSPKI = SubjectPublicKeyInfo.getInstance(
                        subjectPqcPublicKey.getEncoded());
                csr = csrBuilder.build(signer.classical(), pqcSPKI, signer.pqc());
                logger.fine("Generated hybrid PKCS#10 CSR (classical + PQC) for subject: " + subjectDN);
            } else {
                csr = csrBuilder.build(signer.classical());
                logger.fine("Generated classical-only PKCS#10 CSR for subject: " + subjectDN);
            }

            return csr;

        } catch (CertificateException e) {
            throw e;
        } catch (Exception e) {
            throw new CertificateException("Failed to build hybrid PKCS#10 CSR", e);
        }
    }

    /** Same as the constructor. */
    public static CertificateSigningRequestBuilder builder(String subjectDN, HybridKeyPair keyPair) {
        return new CertificateSigningRequestBuilder(subjectDN, keyPair);
    }
}
