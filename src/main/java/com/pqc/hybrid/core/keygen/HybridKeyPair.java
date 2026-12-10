package com.pqc.hybrid.core.keygen;

import java.security.PrivateKey;
import java.security.PublicKey;
import java.util.Objects;
import javax.security.auth.Destroyable;

/**
 * A hybrid key pair: a classical pair (RSA or ECDSA), which today's software understands, and
 * an ML-DSA pair, which stays safe against quantum computers. They are always used together.
 *
 * @param classicalAlgorithm e.g. {@code "ECDSA"}
 * @param pqcAlgorithm       e.g. {@code "ML-DSA-65"}
 */
public record HybridKeyPair(PublicKey classicalPublicKey,
                            PrivateKey classicalPrivateKey,
                            PublicKey pqcPublicKey,
                            PrivateKey pqcPrivateKey,
                            String classicalAlgorithm,
                            String pqcAlgorithm) {

    public HybridKeyPair {
        Objects.requireNonNull(classicalPublicKey, "Classical public key cannot be null");
        Objects.requireNonNull(classicalPrivateKey, "Classical private key cannot be null");
        Objects.requireNonNull(pqcPublicKey, "PQC public key cannot be null");
        Objects.requireNonNull(pqcPrivateKey, "PQC private key cannot be null");
        Objects.requireNonNull(classicalAlgorithm, "Classical algorithm name cannot be null");
        Objects.requireNonNull(pqcAlgorithm, "PQC algorithm name cannot be null");
    }

    /** A short label such as {@code "ECDSA + ML-DSA-65"}. */
    public String label() {
        return classicalAlgorithm + " + " + pqcAlgorithm;
    }

    /**
     * Tries to wipe the private keys from memory. Not every key type allows it, so this is best
     * effort. Don't use the key pair afterwards.
     */
    public void destroy() {
        for (PrivateKey key : new PrivateKey[] {classicalPrivateKey, pqcPrivateKey}) {
            if (key instanceof Destroyable d) {
                try {
                    d.destroy();
                } catch (Exception e) {
                    // best effort: many providers do not support destroy()
                }
            }
        }
    }

    /** Shows only the algorithm names, never the keys. */
    @Override
    public String toString() {
        return "HybridKeyPair{" + label() + "}";
    }
}
