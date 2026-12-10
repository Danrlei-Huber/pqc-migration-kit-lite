package com.pqc.hybrid.core.api;

import com.pqc.hybrid.core.certificate.CertificateSigningRequestBuilder;
import com.pqc.hybrid.core.certificate.HybridCertificateAuthority;
import com.pqc.hybrid.core.certificate.HybridCertificateValidator;
import com.pqc.hybrid.core.certificate.HybridSigner;
import com.pqc.hybrid.core.certificate.HybridX509CertificateBuilder;
import com.pqc.hybrid.core.certificate.ValidationPolicy;
import com.pqc.hybrid.core.config.CryptographicProviderFactory;
import com.pqc.hybrid.core.config.HybridAlgorithmPair;
import com.pqc.hybrid.core.config.HybridCertificateConfig;
import com.pqc.hybrid.core.exception.CertificateException;
import com.pqc.hybrid.core.exception.InvalidSignatureException;
import com.pqc.hybrid.core.exception.PQCHybridException;
import com.pqc.hybrid.core.keygen.HybridKeyGenerator;
import com.pqc.hybrid.core.keygen.HybridKeyPair;
import com.pqc.hybrid.core.model.HybridCertificateInfo;
import com.pqc.hybrid.core.signature.HybridSignatureManager;

import org.bouncycastle.pkcs.PKCS10CertificationRequest;

import java.security.PublicKey;
import java.security.cert.X509Certificate;
import java.util.List;

/**
 * The main entry point of the library. From here you can create hybrid keys, sign data, issue
 * certificates and CSRs, and validate certificate chains.
 *
 * <p>"Hybrid" means every key and signature has two halves: a classical one (RSA or ECDSA) and a
 * post-quantum one (ML-DSA). Creating the object is all the setup you need. Each method just
 * calls another class of the library, and you can use those classes directly if you prefer.
 *
 * <pre>{@code
 * PQCHybridCertificateAPI api = new PQCHybridCertificateAPI();
 *
 * HybridKeyPair keyPair = api.generateHybridKeyPair(128);       // ECDSA P-256 + ML-DSA-44
 *
 * byte[] data = "Important message".getBytes();
 * byte[] signature = api.signData(data, keyPair);
 * boolean isValid = api.verifySignature(data, signature, keyPair);
 *
 * HybridCertificateConfig config = HybridCertificateConfig.builder()
 *     .withSubjectDN("CN=example.com,O=Example,C=US")
 *     .build();
 * X509Certificate cert = api.generateHybridCertificate(config, keyPair);
 * }</pre>
 */
public final class PQCHybridCertificateAPI {

    private static final String VERSION = "1.0.0-BETA";

    /**
     * Sets up BouncyCastle (only the first time) and checks that ML-DSA is available.
     *
     * @throws PQCHybridException if BouncyCastle or ML-DSA can't be used
     */
    public PQCHybridCertificateAPI() {
        CryptographicProviderFactory.initialize();
        CryptographicProviderFactory.validateRequiredAlgorithms();
    }

    /** Returns the library version, e.g. {@code 1.0.0-BETA}. */
    public String getVersion() {
        return VERSION;
    }

    // ---------------------------------------------------------------- keys

    /**
     * Creates a hybrid key pair, picking the usual algorithms for the given security level.
     *
     * @param securityLevelBits 128, 192 or 256
     */
    public HybridKeyPair generateHybridKeyPair(int securityLevelBits) {
        return HybridKeyGenerator.generate(HybridAlgorithmPair.recommended(securityLevelBits));
    }

    /** Creates a hybrid key pair with the algorithms you choose. */
    public HybridKeyPair generateHybridKeyPair(HybridAlgorithmPair algorithmPair) {
        return HybridKeyGenerator.generate(algorithmPair);
    }

    // ---------------------------------------------------------------- data signatures

    /**
     * Signs data with both keys of the pair. The result holds the two signatures together; see
     * {@link HybridSignatureManager} for its format.
     */
    public byte[] signData(byte[] data, HybridKeyPair keyPair) {
        return HybridSignatureManager.sign(data, keyPair);
    }

    /**
     * Same as {@link #signData(byte[], HybridKeyPair)}, but binds the ML-DSA signature to a
     * context string. The signature will only verify with the same context.
     *
     * @param ctx up to 255 bytes; null or empty means no context
     */
    public byte[] signData(byte[] data, HybridKeyPair keyPair, byte[] ctx) {
        return HybridSignatureManager.sign(data, keyPair, ctx);
    }

    /**
     * Checks a hybrid signature. Returns true only if both the classical and the ML-DSA
     * signatures are valid.
     *
     * @throws InvalidSignatureException if the signature bytes are broken or the check itself fails
     */
    public boolean verifySignature(byte[] data, byte[] signature, HybridKeyPair keyPair)
            throws InvalidSignatureException {
        return HybridSignatureManager.verify(data, signature, keyPair);
    }

    /**
     * Checks a hybrid signature that was made with a context string.
     *
     * @param ctx the same context that was used to sign
     */
    public boolean verifySignature(byte[] data, byte[] signature, HybridKeyPair keyPair, byte[] ctx)
            throws InvalidSignatureException {
        return HybridSignatureManager.verify(data, signature, keyPair, ctx);
    }

    // ---------------------------------------------------------------- certificates

    /** Creates a self-signed hybrid certificate. */
    public X509Certificate generateHybridCertificate(HybridCertificateConfig config, HybridKeyPair keyPair)
            throws CertificateException {
        return new HybridX509CertificateBuilder(config, keyPair).build();
    }

    /**
     * Creates a self-signed certificate. Pass {@code false} to leave out the post-quantum part and
     * get a plain classical certificate.
     */
    public X509Certificate generateHybridCertificateWithPQCExtensions(HybridCertificateConfig config,
                                                                      HybridKeyPair keyPair,
                                                                      boolean includePQCExtensions)
            throws CertificateException {
        return new HybridX509CertificateBuilder(config, keyPair)
                .withPQCExtensions(includePQCExtensions)
                .build();
    }

    /**
     * Creates a certificate when the private keys live somewhere else, such as an HSM, a token or
     * a cloud KMS. You give the subject's public keys and a {@link HybridSigner} that knows how to
     * sign; the private keys never have to be loaded here.
     *
     * @param config                    names, validity, serial number and other settings
     * @param subjectClassicalPublicKey the subject's classical public key
     * @param subjectPqcPublicKey       the subject's ML-DSA public key; may be null only when the
     *                                  signer has no ML-DSA half
     * @param issuerSigner              signs the certificate; without an ML-DSA half the result is a
     *                                  classical-only certificate
     * @param issuerCertificate         the issuer's certificate, or null for a self-signed one
     */
    public X509Certificate generateHybridCertificate(HybridCertificateConfig config,
                                                     PublicKey subjectClassicalPublicKey,
                                                     PublicKey subjectPqcPublicKey,
                                                     HybridSigner issuerSigner,
                                                     X509Certificate issuerCertificate)
            throws CertificateException {
        return HybridX509CertificateBuilder.build(config, subjectClassicalPublicKey, subjectPqcPublicKey,
                issuerSigner, issuerCertificate);
    }

    /**
     * Creates a root CA with a self-signed hybrid certificate.
     *
     * @param config remember to call {@code asCertificateAuthority(true)} on its builder
     */
    public HybridCertificateAuthority createRootCA(HybridCertificateConfig config, HybridKeyPair caKeyPair)
            throws CertificateException {
        return HybridCertificateAuthority.createRoot(config, caKeyPair);
    }

    /**
     * Has the CA issue a hybrid certificate, either for another CA or for an end user.
     *
     * @param subjectKeyPair only its public keys are used
     */
    public X509Certificate issueCertificate(HybridCertificateAuthority ca,
                                            HybridCertificateConfig subjectConfig,
                                            HybridKeyPair subjectKeyPair) throws CertificateException {
        return ca.issueCertificate(subjectConfig, subjectKeyPair);
    }

    /**
     * Collects the hybrid details of a certificate (algorithms, ML-DSA key and signature) in one
     * object.
     *
     * @param keyPair optional; if given, its algorithm names and ML-DSA public key are used
     */
    public HybridCertificateInfo getCertificateInfo(X509Certificate certificate, HybridKeyPair keyPair) {
        return HybridCertificateValidator.extractCertificateInfo(certificate, keyPair);
    }

    // ---------------------------------------------------------------- CSRs

    /** Creates a hybrid certificate signing request (PKCS#10), signed with both keys of the pair. */
    public PKCS10CertificationRequest generateCertificateSigningRequest(String subjectDN, HybridKeyPair keyPair)
            throws CertificateException {
        return new CertificateSigningRequestBuilder(subjectDN, keyPair).build();
    }

    /**
     * Creates a CSR when the private keys live somewhere else (HSM, token, KMS). If the signer has
     * no ML-DSA half, the CSR is classical-only.
     */
    public PKCS10CertificationRequest generateCertificateSigningRequest(String subjectDN,
                                                                        PublicKey subjectClassicalPublicKey,
                                                                        PublicKey subjectPqcPublicKey,
                                                                        HybridSigner signer)
            throws CertificateException {
        return CertificateSigningRequestBuilder.build(subjectDN, subjectClassicalPublicKey,
                subjectPqcPublicKey, signer);
    }

    // ---------------------------------------------------------------- validation

    /**
     * Tells whether the certificate has the three extensions that hold the post-quantum key and
     * signature. It only checks that they are present, not that the signature is valid.
     */
    public boolean validatePQCExtensions(X509Certificate certificate) {
        return HybridCertificateValidator.validatePQCExtensions(certificate);
    }

    /**
     * Checks a certificate against the certificate of whoever issued it, using the strict policy
     * (both signatures must be valid). For a self-signed root, pass the certificate twice.
     */
    public HybridCertificateValidator.ValidationResult validateCertificateAgainstIssuer(
            X509Certificate certificate, X509Certificate issuerCertificate) {
        return HybridCertificateValidator.validateAgainstIssuer(certificate, issuerCertificate);
    }

    /**
     * Checks a certificate against its issuer, using the policy you choose.
     *
     * @return {@code isAccepted()} gives the answer and {@code getReasons()} says why
     */
    public HybridCertificateValidator.ValidationResult validateCertificateAgainstIssuer(
            X509Certificate certificate, X509Certificate issuerCertificate, ValidationPolicy policy) {
        return HybridCertificateValidator.validateAgainstIssuer(certificate, issuerCertificate, policy);
    }

    /**
     * Checks a whole certificate chain, both the classical and the post-quantum signatures, using
     * the strict policy. Order the list from the end certificate to the self-signed root.
     */
    public HybridCertificateValidator.HybridChainValidationResult validateCertificateChain(
            List<X509Certificate> chain) {
        return HybridCertificateValidator.validateHybridChain(chain);
    }

    /**
     * Checks a whole certificate chain using the policy you choose.
     *
     * @return {@code accepted()} gives the answer
     */
    public HybridCertificateValidator.HybridChainValidationResult validateCertificateChain(
            List<X509Certificate> chain, ValidationPolicy policy) {
        return HybridCertificateValidator.validateHybridChain(chain, policy);
    }

    /** Returns a one-line description of the library and its version. */
    public static String getLibraryInfo() {
        return String.format("PQC Hybrid Certificates Library v%s (BouncyCastle 1.84, Java 21+)", VERSION);
    }

    @Override
    public String toString() {
        return "PQCHybridCertificateAPI{version=" + VERSION + "}";
    }
}
