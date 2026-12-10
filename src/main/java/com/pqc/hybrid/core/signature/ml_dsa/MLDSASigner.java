package com.pqc.hybrid.core.signature.ml_dsa;

import com.pqc.hybrid.core.config.CryptographicProviderFactory;
import com.pqc.hybrid.core.exception.PQCHybridException;

import org.bouncycastle.jcajce.spec.ContextParameterSpec;

import java.security.PrivateKey;
import java.security.Provider;
import java.security.Signature;
import java.util.Objects;

/**
 * Signs data with ML-DSA (FIPS 204, formerly called Dilithium), the post-quantum half of every
 * hybrid signature. Keeping it in one place makes it easy to test. BouncyCastle does the work.
 *
 * @see MLDSAVerifier
 */
public final class MLDSASigner {

    private MLDSASigner() {
        throw new AssertionError("Cannot instantiate MLDSASigner");
    }

    /**
     * Signs {@code data} with an ML-DSA private key.
     *
     * @param algorithm e.g. {@code "ML-DSA-44"}
     * @throws PQCHybridException if signing fails
     */
    public static byte[] sign(byte[] data, PrivateKey privateKey, String algorithm) {
        return sign(data, privateKey, algorithm, null);
    }

    /**
     * Signs {@code data} with an ML-DSA private key and a context string.
     *
     * <p>The context becomes part of the signature, so it will only verify with the same context.
     * This stops a signature made for one purpose from being reused for another.
     *
     * @param algorithm e.g. {@code "ML-DSA-44"}
     * @param context   up to 255 bytes; null or empty means no context
     * @throws PQCHybridException if signing fails or the context is too long
     */
    public static byte[] sign(byte[] data, PrivateKey privateKey, String algorithm, byte[] context) {
        Objects.requireNonNull(data, "Data cannot be null");
        Objects.requireNonNull(privateKey, "Private key cannot be null");
        Objects.requireNonNull(algorithm, "Algorithm cannot be null");

        try {
            CryptographicProviderFactory.initialize();
            Provider provider = CryptographicProviderFactory.getProvider();

            Signature signer = Signature.getInstance(algorithm, provider);
            // initSign must come first: the provider rejects a context before it holds a key.
            signer.initSign(privateKey);
            applyContext(signer, context);
            signer.update(data);
            return signer.sign();
        } catch (Exception e) {
            throw new PQCHybridException("ML-DSA signing failed: " + e.getMessage(), e);
        }
    }

    /** Sets the context on a {@link Signature}. Null or empty does nothing. */
    static void applyContext(Signature signature, byte[] context)
            throws java.security.InvalidAlgorithmParameterException {
        if (context != null && context.length > 0) {
            signature.setParameter(new ContextParameterSpec(context));
        }
    }

}
