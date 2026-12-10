package com.pqc.hybrid.core.signature.ml_dsa;

import com.pqc.hybrid.core.config.CryptographicProviderFactory;
import com.pqc.hybrid.core.exception.PQCHybridException;

import java.security.Provider;
import java.security.PublicKey;
import java.security.Signature;
import java.util.Objects;

/**
 * Checks ML-DSA signatures, for both data signatures and certificates. The counterpart of
 * {@link MLDSASigner}.
 *
 * <p>A wrong signature returns {@code false}. If the check can't be done at all (unknown
 * algorithm, broken signature, bad key), it throws {@link PQCHybridException} instead, so you can
 * tell "not genuine" apart from "couldn't check".
 *
 * @see MLDSASigner
 */
public final class MLDSAVerifier {

    private MLDSAVerifier() {
        throw new AssertionError("Cannot instantiate MLDSAVerifier");
    }

    /**
     * Checks an ML-DSA signature over {@code data}.
     *
     * @param algorithm e.g. {@code "ML-DSA-44"}
     * @throws PQCHybridException if the check can't be done
     */
    public static boolean verify(byte[] data, byte[] signature, PublicKey publicKey, String algorithm) {
        return verify(data, signature, publicKey, algorithm, null);
    }

    /**
     * Checks an ML-DSA signature that was made with a context string. It must be the same context
     * used to sign; null or empty means no context.
     *
     * @param algorithm e.g. {@code "ML-DSA-44"}
     * @throws PQCHybridException if the check can't be done
     */
    public static boolean verify(byte[] data, byte[] signature, PublicKey publicKey,
                                 String algorithm, byte[] context) {
        Objects.requireNonNull(data, "Data cannot be null");
        Objects.requireNonNull(signature, "Signature cannot be null");
        Objects.requireNonNull(publicKey, "Public key cannot be null");
        Objects.requireNonNull(algorithm, "Algorithm cannot be null");

        try {
            CryptographicProviderFactory.initialize();
            Provider provider = CryptographicProviderFactory.getProvider();

            Signature verifier = Signature.getInstance(algorithm, provider);
            // initVerify must come first: the provider rejects a context before it holds a key.
            verifier.initVerify(publicKey);
            MLDSASigner.applyContext(verifier, context);
            verifier.update(data);
            return verifier.verify(signature);
        } catch (Exception e) {
            throw new PQCHybridException("ML-DSA verification failed: " + e.getMessage(), e);
        }
    }

}
