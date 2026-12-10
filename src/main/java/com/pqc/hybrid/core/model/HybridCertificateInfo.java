package com.pqc.hybrid.core.model;

import com.pqc.hybrid.core.certificate.asn1.PQCExtensionsStructure;

import java.security.cert.X509Certificate;
import java.util.Objects;

/**
 * The hybrid details of a certificate gathered in one place. Any field can be null when the
 * information isn't available.
 *
 * @param certificate        the certificate itself
 * @param classicalAlgorithm classical algorithm name, taken from the key pair you passed
 * @param pqcAlgorithm       ML-DSA algorithm name, taken from the key pair you passed
 * @param pqcAlgorithmOid    OID of the post-quantum signature algorithm in the certificate
 * @param pqcSignature       the post-quantum signature in the certificate
 * @param pqcPublicKey       the ML-DSA public key of the key pair you passed
 * @param pqcExtensions      the three post-quantum extensions; null if any is missing
 */
public record HybridCertificateInfo(X509Certificate certificate,
                                    String classicalAlgorithm,
                                    String pqcAlgorithm,
                                    String pqcAlgorithmOid,
                                    byte[] pqcSignature,
                                    byte[] pqcPublicKey,
                                    PQCExtensionsStructure pqcExtensions) {

    public HybridCertificateInfo {
        Objects.requireNonNull(certificate, "Certificate is required");
        pqcSignature = (pqcSignature != null) ? pqcSignature.clone() : null;
        pqcPublicKey = (pqcPublicKey != null) ? pqcPublicKey.clone() : null;
    }

    @Override
    public byte[] pqcSignature() {
        return (pqcSignature != null) ? pqcSignature.clone() : null;
    }

    @Override
    public byte[] pqcPublicKey() {
        return (pqcPublicKey != null) ? pqcPublicKey.clone() : null;
    }

    public boolean hasPQCExtensions() {
        return pqcExtensions != null;
    }

    public boolean hasPQCSignature() {
        return pqcSignature != null && pqcSignature.length > 0;
    }

    public String subjectDN() {
        return certificate.getSubjectX500Principal().getName();
    }

    public String issuerDN() {
        return certificate.getIssuerX500Principal().getName();
    }

    @Override
    public String toString() {
        return "HybridCertificateInfo{classicalAlgorithm=" + classicalAlgorithm
                + ", pqcAlgorithm=" + pqcAlgorithm
                + ", pqcAlgorithmOid=" + pqcAlgorithmOid
                + ", hasPQCExtensions=" + hasPQCExtensions()
                + ", hasPQCSignature=" + hasPQCSignature()
                + ", subject=" + subjectDN() + '}';
    }
}
