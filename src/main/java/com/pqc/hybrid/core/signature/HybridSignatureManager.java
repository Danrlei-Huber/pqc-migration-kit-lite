package com.pqc.hybrid.core.signature;

import com.pqc.hybrid.core.config.ClassicalAlgorithm;
import com.pqc.hybrid.core.config.CryptographicProviderFactory;
import com.pqc.hybrid.core.exception.InvalidSignatureException;
import com.pqc.hybrid.core.exception.PQCHybridException;
import com.pqc.hybrid.core.keygen.HybridKeyPair;
import com.pqc.hybrid.core.signature.ml_dsa.MLDSASigner;
import com.pqc.hybrid.core.signature.ml_dsa.MLDSAVerifier;

import java.nio.ByteBuffer;
import java.security.Signature;
import java.util.Objects;

/**
 * Signs and verifies any data with a hybrid key: one classical signature (RSA or ECDSA) and one
 * ML-DSA signature. A signature is only valid if both parts are.
 *
 * <p>The two signatures are stored together like this: 4 bytes with the length of the classical
 * signature, then the classical signature, then the ML-DSA signature. The length is needed
 * because ECDSA signatures don't always have the same size.
 *
 * <p>You can also pass a context string. Only ML-DSA supports it (RSA and ECDSA have nothing
 * similar), but since both parts must be valid, a signature made with one context still won't
 * verify with another. Null or empty means no context.
 */
public final class HybridSignatureManager {

    private HybridSignatureManager() {
        throw new AssertionError("Cannot instantiate HybridSignatureManager");
    }

    /** Signs {@code data} with both keys, without a context. */
    public static byte[] sign(byte[] data, HybridKeyPair keyPair) {
        return sign(data, keyPair, null);
    }

    /**
     * Signs {@code data} with both keys.
     *
     * @param context up to 255 bytes; null or empty means no context
     * @throws PQCHybridException if signing fails
     */
    public static byte[] sign(byte[] data, HybridKeyPair keyPair, byte[] context) {
        Objects.requireNonNull(data, "Data cannot be null");
        Objects.requireNonNull(keyPair, "Key pair cannot be null");
        try {
            Signature classical = classicalSignature(keyPair);
            classical.initSign(keyPair.classicalPrivateKey());
            classical.update(data);
            byte[] classicalSig = classical.sign();

            byte[] pqcSig = MLDSASigner.sign(data, keyPair.pqcPrivateKey(),
                    keyPair.pqcPrivateKey().getAlgorithm(), context);

            return ByteBuffer.allocate(Integer.BYTES + classicalSig.length + pqcSig.length)
                    .putInt(classicalSig.length)
                    .put(classicalSig)
                    .put(pqcSig)
                    .array();
        } catch (PQCHybridException e) {
            throw e;
        } catch (Exception e) {
            throw new PQCHybridException("Hybrid signature generation failed", e);
        }
    }

    /** Checks a signature that was made without a context. */
    public static boolean verify(byte[] data, byte[] signature, HybridKeyPair keyPair)
            throws InvalidSignatureException {
        return verify(data, signature, keyPair, null);
    }

    /**
     * Checks a hybrid signature.
     *
     * @param context the same context that was used to sign
     * @return true only if both signatures are valid
     * @throws InvalidSignatureException if the signature bytes are broken or the check itself fails
     */
    public static boolean verify(byte[] data, byte[] signature, HybridKeyPair keyPair, byte[] context)
            throws InvalidSignatureException {
        Objects.requireNonNull(data, "Data cannot be null");
        Objects.requireNonNull(signature, "Signature cannot be null");
        Objects.requireNonNull(keyPair, "Key pair cannot be null");

        if (signature.length < Integer.BYTES) {
            throw new InvalidSignatureException("Invalid hybrid signature encoding: too short");
        }
        ByteBuffer buffer = ByteBuffer.wrap(signature);
        int classicalLen = buffer.getInt();
        if (classicalLen < 0 || classicalLen > buffer.remaining()) {
            throw new InvalidSignatureException("Invalid hybrid signature encoding: bad classical length");
        }
        byte[] classicalSig = new byte[classicalLen];
        buffer.get(classicalSig);
        byte[] pqcSig = new byte[buffer.remaining()];
        buffer.get(pqcSig);

        try {
            Signature classical = classicalSignature(keyPair);
            classical.initVerify(keyPair.classicalPublicKey());
            classical.update(data);
            boolean classicalValid = classical.verify(classicalSig);

            // The ML-DSA parameter set comes from the verification key, never from the signature
            // being checked, so a forged blob cannot steer which algorithm verifies it.
            boolean pqcValid = MLDSAVerifier.verify(data, pqcSig, keyPair.pqcPublicKey(),
                    keyPair.pqcPublicKey().getAlgorithm(), context);

            return classicalValid && pqcValid;
        } catch (Exception e) {
            throw new InvalidSignatureException("Hybrid signature verification failed", e);
        }
    }

    /**
     * Picks the classical algorithm from the key itself, so it fits the key's strength and
     * signing and verifying always use the same one.
     */
    private static Signature classicalSignature(HybridKeyPair keyPair) throws Exception {
        CryptographicProviderFactory.initialize();
        return Signature.getInstance(
                ClassicalAlgorithm.getSignatureAlgorithmForKey(keyPair.classicalPublicKey()),
                CryptographicProviderFactory.getProvider());
    }
}
