package com.pqc.hybrid.core.certificate;

import com.pqc.hybrid.core.certificate.asn1.PQCExtensionsStructure;
import com.pqc.hybrid.core.config.CryptographicProviderFactory;
import com.pqc.hybrid.core.config.PQCAlgorithm;
import com.pqc.hybrid.core.exception.CertificateException;
import com.pqc.hybrid.core.exception.InvalidSignatureException;
import com.pqc.hybrid.core.keygen.HybridKeyPair;
import com.pqc.hybrid.core.model.HybridCertificateInfo;
import com.pqc.hybrid.core.signature.ml_dsa.MLDSAVerifier;

import org.bouncycastle.asn1.ASN1BitString;
import org.bouncycastle.asn1.ASN1Encoding;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.ASN1OctetString;
import org.bouncycastle.asn1.DERBitString;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.Extensions;
import org.bouncycastle.asn1.x509.ExtensionsGenerator;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.bouncycastle.asn1.x509.TBSCertificate;
import org.bouncycastle.asn1.x509.V3TBSCertificateGenerator;
import org.bouncycastle.openssl.jcajce.JcaPEMKeyConverter;

import java.io.IOException;
import java.security.PublicKey;
import java.security.SignatureException;
import java.security.cert.CertPath;
import java.security.cert.CertPathValidator;
import java.security.cert.CertPathValidatorException;
import java.security.cert.Certificate;
import java.security.cert.CertificateFactory;
import java.security.cert.PKIXCertPathChecker;
import java.security.cert.PKIXParameters;
import java.security.cert.TrustAnchor;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Collection;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.logging.Logger;

/**
 * Checks hybrid certificates and chains.
 *
 * <p>A hybrid certificate carries two signatures from its issuer: the normal classical one and a
 * post-quantum (ML-DSA) one stored in extensions. The methods here check each part on its own, or
 * a certificate against its issuer, or a whole chain. Use a {@link ValidationPolicy} to decide
 * which signatures must be valid for a certificate to be accepted.
 */
public final class HybridCertificateValidator {

    private static final Logger logger = Logger.getLogger(HybridCertificateValidator.class.getName());

    // Catalyst alt-signature extension OIDs (X.509 2019, id-ce 73/74/72).
    private static final String ALT_SIGNATURE_ALGORITHM = Extension.altSignatureAlgorithm.getId();
    private static final String ALT_SIGNATURE_VALUE = Extension.altSignatureValue.getId();
    private static final String SUBJECT_ALT_PUBLIC_KEY_INFO = Extension.subjectAltPublicKeyInfo.getId();

    private HybridCertificateValidator() {
        throw new AssertionError("Cannot instantiate HybridCertificateValidator");
    }

    /** Tells whether the certificate is valid right now (not expired and not too early). */
    public static boolean validateNotExpired(X509Certificate certificate) {
        Objects.requireNonNull(certificate, "Certificate cannot be null");
        try {
            certificate.checkValidity();
            logger.fine("Certificate validity period check passed");
            return true;
        } catch (java.security.cert.CertificateExpiredException e) {
            logger.warning("Certificate has expired: " + e.getMessage());
            return false;
        } catch (java.security.cert.CertificateNotYetValidException e) {
            logger.warning("Certificate not yet valid: " + e.getMessage());
            return false;
        }
    }

    /**
     * Tells whether the certificate has both a subject name and an issuer name.
     *
     * <p>It only looks at this one certificate. To check that the issuer name matches the
     * certificate that signed it, use {@link #validateIssuerLinkage(X509Certificate, X509Certificate)}.
     */
    public static boolean validateDNs(X509Certificate certificate) {
        Objects.requireNonNull(certificate, "Certificate cannot be null");
        String subjectDN = certificate.getSubjectX500Principal().getName();
        String issuerDN = certificate.getIssuerX500Principal().getName();
        boolean valid = subjectDN != null && !subjectDN.isEmpty()
                     && issuerDN != null && !issuerDN.isEmpty();
        if (valid) {
            logger.fine("Certificate DN validation passed");
        } else {
            logger.warning("Certificate DN validation failed");
        }
        return valid;
    }

    /**
     * Tells whether the certificate's issuer name is the subject name of {@code issuerCertificate},
     * which is how certificates link up in a chain (RFC 5280).
     *
     * <p>Names are compared by meaning, not as raw text, so two spellings of the same name match.
     */
    public static boolean validateIssuerLinkage(X509Certificate certificate,
                                                X509Certificate issuerCertificate) {
        Objects.requireNonNull(certificate, "Certificate cannot be null");
        Objects.requireNonNull(issuerCertificate, "Issuer certificate cannot be null");

        boolean linked = certificate.getIssuerX500Principal()
                .equals(issuerCertificate.getSubjectX500Principal());
        if (linked) {
            logger.fine("Issuer name chaining check passed");
        } else {
            logger.warning("Issuer name chaining failed: certificate issuer '"
                    + certificate.getIssuerX500Principal().getName()
                    + "' does not match issuer certificate subject '"
                    + issuerCertificate.getSubjectX500Principal().getName() + "'");
        }
        return linked;
    }

    /** Same as {@link #validateNotExpired(X509Certificate)}. Kept so older code still compiles. */
    public static boolean validateValidityPeriod(X509Certificate certificate) {
        return validateNotExpired(certificate);
    }

    /** Tells whether the certificate has a classical public key that can be read. */
    public static boolean validatePublicKey(X509Certificate certificate) {
        Objects.requireNonNull(certificate, "Certificate cannot be null");
        try {
            PublicKey publicKey = certificate.getPublicKey();
            if (publicKey == null || publicKey.getEncoded() == null) {
                logger.warning("Certificate public key is null or empty");
                return false;
            }
            logger.fine("Public key validation passed (algorithm: " + publicKey.getAlgorithm() + ")");
            return true;
        } catch (Exception e) {
            logger.warning("Public key validation failed: " + e.getMessage());
            return false;
        }
    }

    /**
     * Checks only the classical signature of the certificate with the issuer's public key.
     *
     * @return false if the signature is wrong
     * @throws CertificateException if the check could not be done at all
     */
    public static boolean validateSignature(X509Certificate certificate, PublicKey issuerPublicKey)
            throws CertificateException {
        Objects.requireNonNull(certificate, "Certificate cannot be null");
        Objects.requireNonNull(issuerPublicKey, "Issuer public key cannot be null");
        try {
            certificate.verify(issuerPublicKey);
            logger.fine("Certificate signature verification passed");
            return true;
        } catch (SignatureException e) {
            logger.warning("Certificate signature verification failed: " + e.getMessage());
            return false;
        } catch (Exception e) {
            throw new CertificateException("Signature verification error: " + e.getMessage(), e);
        }
    }

    /**
     * Tells whether the certificate has the three extensions that hold the post-quantum key and
     * signature. It does not check the signature itself.
     */
    public static boolean validatePQCExtensions(X509Certificate certificate) {
        if (certificate == null) {
            logger.warning("Certificate is null");
            return false;
        }
        try {
            Map<String, Extension> pqcExtensions = extractPQCExtensions(certificate);

            boolean hasAlg = pqcExtensions.containsKey(ALT_SIGNATURE_ALGORITHM);
            boolean hasSig = pqcExtensions.containsKey(ALT_SIGNATURE_VALUE);
            boolean hasKey = pqcExtensions.containsKey(SUBJECT_ALT_PUBLIC_KEY_INFO);

            boolean valid = hasAlg && hasSig && hasKey;
            logger.fine("PQC extensions present - alg=" + hasAlg + ", sig=" + hasSig + ", key=" + hasKey);
            return valid;
        } catch (Exception e) {
            logger.warning("PQC extension validation failed: " + e.getMessage());
            return false;
        }
    }

    /** Returns the post-quantum extensions of the certificate, keyed by OID. Missing ones are left out. */
    public static Map<String, Extension> extractPQCExtensions(X509Certificate certificate) {
        Objects.requireNonNull(certificate, "Certificate cannot be null");
        Map<String, Extension> extensions = new HashMap<>();

        try {
            collectPQCExtensions(certificate, certificate.getCriticalExtensionOIDs(), true, extensions);
            collectPQCExtensions(certificate, certificate.getNonCriticalExtensionOIDs(), false, extensions);
        } catch (Exception e) {
            logger.warning("Error extracting PQC extensions: " + e.getMessage());
        }

        return extensions;
    }

    /**
     * Adds the post-quantum extensions listed in {@code oids} to {@code target}. An OID that is
     * already there is skipped, so if critical ones are added first they win.
     */
    private static void collectPQCExtensions(X509Certificate certificate, Set<String> oids,
                                             boolean critical, Map<String, Extension> target) {
        if (oids == null) {
            return;
        }
        for (String oid : oids) {
            if (!isPQCExtensionOid(oid) || target.containsKey(oid)) {
                continue;
            }
            byte[] extValue = certificate.getExtensionValue(oid);
            if (extValue != null) {
                // getExtensionValue() returns the extnValue already wrapped in a DER OCTET STRING,
                // while Extension(oid, critical, byte[]) wraps whatever it is given. Passing the
                // raw bytes therefore double-wraps the value and makes getParsedValue() yield a
                // DEROctetString instead of the real content. Unwrap once so the Extension holds
                // exactly the DER the certificate carries.
                byte[] contents = ASN1OctetString.getInstance(extValue).getOctets();
                target.put(oid, new Extension(new ASN1ObjectIdentifier(oid), critical, contents));
            }
        }
    }

    /** Tells whether {@code oid} is one of the three post-quantum extensions. */
    private static boolean isPQCExtensionOid(String oid) {
        return ALT_SIGNATURE_ALGORITHM.equals(oid)
                || ALT_SIGNATURE_VALUE.equals(oid)
                || SUBJECT_ALT_PUBLIC_KEY_INFO.equals(oid);
    }

    /** Returns the OID of the post-quantum signature algorithm, or null if there is none. */
    public static String extractPQCAlgorithmOID(X509Certificate certificate) {
        Objects.requireNonNull(certificate, "Certificate cannot be null");
        try {
            byte[] extValue = certificate.getExtensionValue(ALT_SIGNATURE_ALGORITHM);
            if (extValue == null) {
                return null;
            }
            ASN1OctetString octetStr = ASN1OctetString.getInstance(extValue);
            AlgorithmIdentifier algId = AlgorithmIdentifier.getInstance(octetStr.getOctets());
            return algId.getAlgorithm().getId();
        } catch (Exception e) {
            logger.warning("Failed to extract PQC algorithm OID: " + e.getMessage());
            return null;
        }
    }

    /** Returns the raw post-quantum signature bytes, or null if there is none. */
    public static byte[] extractPQCSignature(X509Certificate certificate) {
        Objects.requireNonNull(certificate, "Certificate cannot be null");
        try {
            byte[] extValue = certificate.getExtensionValue(ALT_SIGNATURE_VALUE);
            if (extValue == null) {
                return null;
            }
            ASN1OctetString octetStr = ASN1OctetString.getInstance(extValue);
            ASN1BitString bitString = DERBitString.getInstance(octetStr.getOctets());
            return bitString.getOctets();
        } catch (Exception e) {
            logger.warning("Failed to extract PQC signature: " + e.getMessage());
            return null;
        }
    }

    /**
     * Checks the post-quantum signature of the certificate.
     *
     * @param issuerAltPublicKey the issuer's ML-DSA public key (for a self-signed certificate,
     *                           its own key)
     * @return true if the signature is valid
     */
    public static boolean verifyAltSignature(X509Certificate certificate, PublicKey issuerAltPublicKey)
            throws InvalidSignatureException {
        Objects.requireNonNull(certificate, "Certificate cannot be null");
        Objects.requireNonNull(issuerAltPublicKey, "Issuer alternative public key cannot be null");

        try {
            byte[] pqcSignature = extractPQCSignature(certificate);
            if (pqcSignature == null) {
                logger.warning("PQC signature not found in certificate extensions");
                return false;
            }

            String oid = extractPQCAlgorithmOID(certificate);
            PQCAlgorithm pqcAlgorithm = PQCAlgorithm.fromOid(oid);
            String algorithm = (pqcAlgorithm != null) ? pqcAlgorithm.getName() : oid; // raw OID fallback

            byte[] preTbs = reconstructPreTBS(certificate);

            boolean valid = MLDSAVerifier.verify(preTbs, pqcSignature, issuerAltPublicKey, algorithm);

            logger.fine("PQC alternative signature verification result: " + valid);
            return valid;

        } catch (InvalidSignatureException e) {
            throw e;
        } catch (Exception e) {
            throw new InvalidSignatureException("PQC alternative signature verification failed", e);
        }
    }

    /**
     * Returns the certificate's ML-DSA public key, ready to use, or null if it is missing or
     * can't be read.
     */
    public static PublicKey extractAltPublicKey(X509Certificate certificate) {
        Objects.requireNonNull(certificate, "Certificate cannot be null");
        try {
            byte[] extValue = certificate.getExtensionValue(SUBJECT_ALT_PUBLIC_KEY_INFO);
            if (extValue == null) {
                return null;
            }
            ASN1OctetString octetStr = ASN1OctetString.getInstance(extValue);
            SubjectPublicKeyInfo spki = SubjectPublicKeyInfo.getInstance(octetStr.getOctets());
            CryptographicProviderFactory.initialize();
            return new JcaPEMKeyConverter().setProvider("BC").getPublicKey(spki);
        } catch (Exception e) {
            logger.warning("Failed to extract alternative public key: " + e.getMessage());
            return null;
        }
    }

    /**
     * Rebuilds the exact bytes the post-quantum signature was made over. These are the
     * certificate's signed part (TBS) without its {@code signature} field and without the
     * extension that holds the post-quantum signature itself. BouncyCastle builds the same bytes
     * in {@link V3TBSCertificateGenerator#generatePreTBSCertificate()}.
     */
    private static byte[] reconstructPreTBS(X509Certificate certificate) throws Exception {
        TBSCertificate tbs = TBSCertificate.getInstance(certificate.getTBSCertificate());

        ExtensionsGenerator extGen = new ExtensionsGenerator();
        extGen.addExtensions(tbs.getExtensions());
        extGen.removeExtension(Extension.altSignatureValue);
        Extensions preExtensions = extGen.generate();

        V3TBSCertificateGenerator tbsGen = new V3TBSCertificateGenerator();
        // NOTE: the signature field is intentionally NOT set — generatePreTBSCertificate()
        // omits it (and rejects the structure if it is present).
        tbsGen.setSerialNumber(tbs.getSerialNumber());
        tbsGen.setIssuer(tbs.getIssuer());
        tbsGen.setStartDate(tbs.getStartDate());
        tbsGen.setEndDate(tbs.getEndDate());
        tbsGen.setSubject(tbs.getSubject());
        tbsGen.setSubjectPublicKeyInfo(tbs.getSubjectPublicKeyInfo());

        ASN1BitString issuerUniqueId = tbs.getIssuerUniqueId();
        if (issuerUniqueId != null) {
            tbsGen.setIssuerUniqueID(new DERBitString(issuerUniqueId.getBytes(), issuerUniqueId.getPadBits()));
        }
        ASN1BitString subjectUniqueId = tbs.getSubjectUniqueId();
        if (subjectUniqueId != null) {
            tbsGen.setSubjectUniqueID(new DERBitString(subjectUniqueId.getBytes(), subjectUniqueId.getPadBits()));
        }

        tbsGen.setExtensions(preExtensions);

        return tbsGen.generatePreTBSCertificate().getEncoded(ASN1Encoding.DER);
    }

    public static HybridCertificateInfo extractCertificateInfo(X509Certificate certificate,
                                                                HybridKeyPair keyPair) {
        Objects.requireNonNull(certificate, "Certificate cannot be null");

        PQCExtensionsStructure pqcExtensions = null;
        try {
            Map<String, Extension> exts = extractPQCExtensions(certificate);
            if (exts.size() == 3) {
                pqcExtensions = buildPQCExtensionsFromExtMap(exts);
            }
        } catch (Exception e) {
            logger.warning("Failed to build PQC extensions structure: " + e.getMessage());
        }

        return new HybridCertificateInfo(
                certificate,
                keyPair != null ? keyPair.classicalAlgorithm() : null,
                keyPair != null ? keyPair.pqcAlgorithm() : null,
                extractPQCAlgorithmOID(certificate),
                extractPQCSignature(certificate),
                keyPair != null ? keyPair.pqcPublicKey().getEncoded() : null,
                pqcExtensions);
    }

    private static PQCExtensionsStructure buildPQCExtensionsFromExtMap(Map<String, Extension> exts)
            throws IOException {
        Extension altAlg = exts.get(ALT_SIGNATURE_ALGORITHM);
        Extension altSig = exts.get(ALT_SIGNATURE_VALUE);
        Extension altKey = exts.get(SUBJECT_ALT_PUBLIC_KEY_INFO);

        if (altAlg == null || altSig == null || altKey == null) {
            return null;
        }

        // Each getParsedValue() yields the extension's real content: an AlgorithmIdentifier
        // SEQUENCE for 2.5.29.73, a BIT STRING for 2.5.29.74 and a SubjectPublicKeyInfo
        // SEQUENCE for 2.5.29.72.
        AlgorithmIdentifier algId = AlgorithmIdentifier.getInstance(altAlg.getParsedValue());

        byte[] sigBytes = ASN1BitString.getInstance(altSig.getParsedValue()).getOctets();

        SubjectPublicKeyInfo spki = SubjectPublicKeyInfo.getInstance(altKey.getParsedValue());

        return new PQCExtensionsStructure(algId, sigBytes, spki);
    }

    /**
     * Same as {@link #validateAgainstIssuer(X509Certificate, X509Certificate, ValidationPolicy)}
     * with the strict policy.
     */
    public static ValidationResult validateAgainstIssuer(X509Certificate certificate,
                                                         X509Certificate issuerCertificate) {
        return validateAgainstIssuer(certificate, issuerCertificate, ValidationPolicy.strict());
    }

    /**
     * Checks a certificate against the certificate of whoever issued it.
     *
     * <p>All keys come from {@code issuerCertificate}, so you can't pass the wrong one by mistake.
     * It checks the classical signature, the post-quantum signature, the issuer name and the
     * validity dates.
     *
     * <p>Both signatures are always checked and reported. The policy only decides which failures
     * make the certificate rejected; those are listed in {@link ValidationResult#getReasons()}.
     *
     * <p>For a self-signed root, pass the certificate as its own issuer.
     */
    public static ValidationResult validateAgainstIssuer(X509Certificate certificate,
                                                         X509Certificate issuerCertificate,
                                                         ValidationPolicy policy) {
        Objects.requireNonNull(certificate, "Certificate cannot be null");
        Objects.requireNonNull(issuerCertificate, "Issuer certificate cannot be null");
        Objects.requireNonNull(policy, "Policy cannot be null");

        ValidationResult.Builder builder = new ValidationResult.Builder();
        List<ValidationReason> reasons = new ArrayList<>();

        boolean inValidityPeriod = validateNotExpired(certificate);
        builder.notExpiredValid(inValidityPeriod);
        builder.validityPeriodValid(inValidityPeriod);
        if (!inValidityPeriod) {
            reasons.add(new ValidationReason(ValidationReason.Code.CLASSICAL_PATH_INVALID, 0,
                    "certificate is outside its validity period"));
        }

        boolean publicKeyValid = validatePublicKey(certificate);
        builder.publicKeyValid(publicKeyValid);
        if (!publicKeyValid) {
            reasons.add(new ValidationReason(ValidationReason.Code.CLASSICAL_PATH_INVALID, 0,
                    "subject public key is missing or unreadable"));
        }

        boolean namesPresent = validateDNs(certificate);
        boolean linked = validateIssuerLinkage(certificate, issuerCertificate);
        builder.dnsValid(namesPresent && linked);
        if (!namesPresent) {
            reasons.add(new ValidationReason(ValidationReason.Code.CLASSICAL_PATH_INVALID, 0,
                    "subject or issuer name is empty"));
        }
        if (!linked) {
            reasons.add(new ValidationReason(ValidationReason.Code.ISSUER_NAME_MISMATCH, 0,
                    "issuer '" + certificate.getIssuerX500Principal().getName()
                            + "' != issuer certificate subject '"
                            + issuerCertificate.getSubjectX500Principal().getName() + "'"));
        }

        boolean signatureValid;
        try {
            signatureValid = validateSignature(certificate, issuerCertificate.getPublicKey());
        } catch (CertificateException e) {
            logger.warning("Signature validation error: " + e.getMessage());
            signatureValid = false;
        }
        builder.signatureValid(signatureValid);
        if (!signatureValid) {
            reasons.add(new ValidationReason(ValidationReason.Code.CLASSICAL_PATH_INVALID, 0,
                    "classical signature does not verify under the issuer's public key"));
        }

        AltLinkOutcome alt = checkAltLink(certificate, issuerCertificate, policy, 0);
        builder.pqcExtensionsValid(alt.extensionsPresent());
        builder.pqcSignatureValid(alt.signatureValid());
        if (policy.requiresPqc() && alt.reason() != null) {
            reasons.add(alt.reason());
        }

        return builder.policyOutcome(policy, reasons).build();
    }

    /** Same as {@link #validateHybridChain(List, ValidationPolicy)} with the strict policy. */
    public static HybridChainValidationResult validateHybridChain(List<X509Certificate> chain) {
        return validateHybridChain(chain, ValidationPolicy.strict());
    }

    /**
     * Checks a whole certificate chain.
     *
     * <p>Order the list from the end certificate to the root; the last one must be self-signed
     * and is trusted. The classical signatures are checked with Java's standard
     * {@link CertPathValidator}. The post-quantum signatures are checked one link at a time, each
     * with the ML-DSA key of the certificate above it. Both are always checked; the policy decides
     * which failures reject the chain.
     */
    public static HybridChainValidationResult validateHybridChain(List<X509Certificate> chain,
                                                                  ValidationPolicy policy) {
        Objects.requireNonNull(chain, "Chain cannot be null");
        Objects.requireNonNull(policy, "Policy cannot be null");
        if (chain.isEmpty()) {
            throw new IllegalArgumentException("Certificate chain cannot be empty");
        }

        List<ValidationReason> reasons = new ArrayList<>();

        ValidationReason classicalFailure = validateClassicalChain(chain);
        boolean classicalValid = classicalFailure == null;
        if (!classicalValid) {
            reasons.add(classicalFailure);
        }

        boolean pqcValid = true;
        for (int i = 0; i < chain.size(); i++) {
            X509Certificate cert = chain.get(i);
            X509Certificate issuer = (i + 1 < chain.size()) ? chain.get(i + 1) : cert; // root self-issues
            AltLinkOutcome alt = checkAltLink(cert, issuer, policy, i);
            pqcValid &= alt.extensionsPresent() && alt.signatureValid();
            if (policy.requiresPqc() && alt.reason() != null) {
                reasons.add(alt.reason());
            }
        }

        HybridChainValidationResult result =
                new HybridChainValidationResult(classicalValid, pqcValid, policy, reasons);
        logger.fine("Hybrid chain validation: " + result);
        return result;
    }

    /** Returns null if the classical chain is fine, or the reason it is not. */
    private static ValidationReason validateClassicalChain(List<X509Certificate> chain) {
        int rootIndex = chain.size() - 1;
        try {
            CryptographicProviderFactory.initialize();
            X509Certificate root = chain.get(rootIndex);

            // The PKIX CertPath excludes the trust anchor (root).
            List<X509Certificate> path = new ArrayList<>(chain.subList(0, rootIndex));
            if (path.isEmpty()) {
                // Single self-signed certificate: verify its classical signature directly.
                root.verify(root.getPublicKey(), "BC");
                return null;
            }

            CertificateFactory cf = CertificateFactory.getInstance("X.509", "BC");
            CertPath certPath = cf.generateCertPath(path);

            PKIXParameters params = new PKIXParameters(Set.of(new TrustAnchor(root, null)));
            params.setRevocationEnabled(false);
            // Mark the Catalyst alt-signature extensions as handled so PKIX accepts them whether the
            // issuer emitted them critical (strict-hybrid phase) or non-critical (default). Harmless
            // for the non-critical case, required for the critical one.
            params.addCertPathChecker(new HybridExtensionChecker());

            CertPathValidator validator = CertPathValidator.getInstance("PKIX", "BC");
            validator.validate(certPath, params);
            return null;
        } catch (CertPathValidatorException e) {
            logger.warning("Classical chain validation failed: " + e.getMessage());
            return new ValidationReason(ValidationReason.Code.CLASSICAL_PATH_INVALID, e.getIndex(),
                    e.getMessage());
        } catch (Exception e) {
            logger.warning("Classical chain validation failed: " + e.getMessage());
            int index = (rootIndex == 0) ? 0 : -1;
            return new ValidationReason(ValidationReason.Code.CLASSICAL_PATH_INVALID, index,
                    e.getMessage());
        }
    }

    /**
     * Result of checking one post-quantum signature in the chain. The two flags are plain facts;
     * {@code reason} is why the policy rejects this link, or null if it doesn't.
     */
    private record AltLinkOutcome(boolean extensionsPresent, boolean signatureValid,
                                  ValidationReason reason) {
    }

    private static AltLinkOutcome checkAltLink(X509Certificate cert, X509Certificate issuer,
                                               ValidationPolicy policy, int index) {
        if (!validatePQCExtensions(cert)) {
            return new AltLinkOutcome(false, false, new ValidationReason(
                    ValidationReason.Code.ALT_EXTENSIONS_MISSING, index,
                    "subjectAltPublicKeyInfo, altSignatureAlgorithm and altSignatureValue are not all present"));
        }

        PublicKey issuerAltKey = extractAltPublicKey(issuer);
        if (issuerAltKey == null) {
            logger.warning("Missing alternative public key for issuer at chain index " + index);
            return new AltLinkOutcome(true, false, new ValidationReason(
                    ValidationReason.Code.ISSUER_ALT_KEY_MISSING, index,
                    "issuer certificate has no subjectAltPublicKeyInfo"));
        }

        boolean signatureValid;
        try {
            signatureValid = verifyAltSignature(cert, issuerAltKey);
        } catch (InvalidSignatureException e) {
            logger.warning("PQC signature validation error at chain index " + index + ": " + e.getMessage());
            signatureValid = false;
        }

        String oid = extractPQCAlgorithmOID(cert);
        PQCAlgorithm algorithm = PQCAlgorithm.fromOid(oid);
        if (!policy.allowsAltAlgorithm(algorithm)) {
            return new AltLinkOutcome(true, signatureValid, new ValidationReason(
                    ValidationReason.Code.ALT_ALGORITHM_NOT_ALLOWED, index,
                    (algorithm != null ? algorithm.getName() : "OID " + oid)
                            + " is not in " + policy.allowedAltAlgorithms()));
        }
        if (!signatureValid) {
            logger.warning("Alternative (PQC) signature invalid at chain index " + index);
            return new AltLinkOutcome(true, false, new ValidationReason(
                    ValidationReason.Code.ALT_SIGNATURE_INVALID, index,
                    "alternative signature does not verify under the issuer's alternative public key"));
        }
        return new AltLinkOutcome(true, true, null);
    }

    /**
     * Result of checking a chain.
     *
     * @param classicalValid whether all classical signatures are valid
     * @param pqcValid       whether all post-quantum signatures are valid (whatever the policy
     *                       allows)
     * @param policy         the policy used to decide
     * @param reasons        why the chain was rejected; empty if it was accepted
     */
    public record HybridChainValidationResult(boolean classicalValid, boolean pqcValid,
                                              ValidationPolicy policy, List<ValidationReason> reasons) {

        public HybridChainValidationResult {
            Objects.requireNonNull(policy, "Policy cannot be null");
            reasons = List.copyOf(reasons);
        }

        /** The final answer: true when the policy found no reason to reject the chain. */
        public boolean accepted() {
            return reasons.isEmpty();
        }

        /** True only if both the classical and the post-quantum signatures are valid, whatever the policy. */
        public boolean isValid() {
            return classicalValid && pqcValid;
        }
    }

    /**
     * Tells Java's chain validator that we know the post-quantum extensions. Without it, a
     * certificate that marks them critical would be rejected as having unknown extensions.
     */
    private static final class HybridExtensionChecker extends PKIXCertPathChecker {
        private static final Set<String> SUPPORTED = Set.of(
                ALT_SIGNATURE_ALGORITHM,
                ALT_SIGNATURE_VALUE,
                SUBJECT_ALT_PUBLIC_KEY_INFO);

        @Override
        public void init(boolean forward) {
            // stateless
        }

        @Override
        public boolean isForwardCheckingSupported() {
            return true;
        }

        @Override
        public Set<String> getSupportedExtensions() {
            return SUPPORTED;
        }

        @Override
        public void check(Certificate cert, Collection<String> unresolvedCritExts) {
            if (unresolvedCritExts != null) {
                unresolvedCritExts.removeAll(SUPPORTED);
            }
        }
    }

    /**
     * Result of checking one certificate.
     *
     * <p>Each flag tells whether one check passed. The final answer is {@link #isAccepted()},
     * decided by the policy and explained by {@link #getReasons()}. If no policy was used, it is
     * simply {@link #isAllValid()}.
     */
    public static class ValidationResult {
        private final boolean notExpiredValid;
        private final boolean dnsValid;
        private final boolean validityPeriodValid;
        private final boolean publicKeyValid;
        private final boolean signatureValid;
        private final boolean pqcExtensionsValid;
        private final boolean pqcSignatureValid;
        private final ValidationPolicy policy;
        private final List<ValidationReason> reasons;

        private ValidationResult(Builder b) {
            this.notExpiredValid = b.notExpiredValid;
            this.dnsValid = b.dnsValid;
            this.validityPeriodValid = b.validityPeriodValid;
            this.publicKeyValid = b.publicKeyValid;
            this.signatureValid = b.signatureValid;
            this.pqcExtensionsValid = b.pqcExtensionsValid;
            this.pqcSignatureValid = b.pqcSignatureValid;
            this.policy = b.policy;
            this.reasons = List.copyOf(b.reasons);
        }

        public boolean isNotExpiredValid() { return notExpiredValid; }
        public boolean isDnsValid() { return dnsValid; }
        public boolean isValidityPeriodValid() { return validityPeriodValid; }
        public boolean isPublicKeyValid() { return publicKeyValid; }
        public boolean isSignatureValid() { return signatureValid; }
        public boolean isPqcExtensionsValid() { return pqcExtensionsValid; }
        public boolean isPqcSignatureValid() { return pqcSignatureValid; }

        public boolean isAllValid() {
            return notExpiredValid && dnsValid && validityPeriodValid
                && publicKeyValid && signatureValid && pqcExtensionsValid && pqcSignatureValid;
        }

        public boolean isHybridFullyValid() {
            return pqcExtensionsValid && pqcSignatureValid;
        }

        /** The final answer: decided by the policy if there is one, otherwise {@link #isAllValid()}. */
        public boolean isAccepted() {
            return (policy != null) ? reasons.isEmpty() : isAllValid();
        }

        /** Why the certificate was rejected. Empty if it was accepted or no policy was used. */
        public List<ValidationReason> getReasons() { return reasons; }

        /** The policy that decided {@link #isAccepted()}, or null if none was used. */
        public ValidationPolicy getPolicy() { return policy; }

        public static class Builder {
            private boolean notExpiredValid = false;
            private boolean dnsValid = false;
            private boolean validityPeriodValid = false;
            private boolean publicKeyValid = false;
            private boolean signatureValid = false;
            private boolean pqcExtensionsValid = false;
            private boolean pqcSignatureValid = false;
            private ValidationPolicy policy;
            private List<ValidationReason> reasons = List.of();

            public Builder notExpiredValid(boolean valid) { this.notExpiredValid = valid; return this; }
            public Builder dnsValid(boolean valid) { this.dnsValid = valid; return this; }
            public Builder validityPeriodValid(boolean valid) { this.validityPeriodValid = valid; return this; }
            public Builder publicKeyValid(boolean valid) { this.publicKeyValid = valid; return this; }
            public Builder signatureValid(boolean valid) { this.signatureValid = valid; return this; }
            public Builder pqcExtensionsValid(boolean valid) { this.pqcExtensionsValid = valid; return this; }
            public Builder pqcSignatureValid(boolean valid) { this.pqcSignatureValid = valid; return this; }

            /** Sets the policy used and the reasons it rejected the certificate. */
            public Builder policyOutcome(ValidationPolicy policy, List<ValidationReason> reasons) {
                this.policy = Objects.requireNonNull(policy, "Policy cannot be null");
                this.reasons = Objects.requireNonNull(reasons, "Reasons cannot be null");
                return this;
            }

            public ValidationResult build() {
                return new ValidationResult(this);
            }
        }

        @Override
        public String toString() {
            return String.format(
                    "ValidationResult{notExpired=%b, dns=%b, validity=%b, pubkey=%b, sig=%b, pqcExt=%b, pqcSig=%b, all=%b, accepted=%b, reasons=%s}",
                    notExpiredValid, dnsValid, validityPeriodValid, publicKeyValid,
                    signatureValid, pqcExtensionsValid, pqcSignatureValid, isAllValid(),
                    isAccepted(), reasons);
        }
    }
}
