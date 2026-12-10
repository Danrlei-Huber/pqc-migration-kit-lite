package com.pqc.hybrid.core.keygen;

import com.pqc.hybrid.core.config.ClassicalAlgorithm;
import com.pqc.hybrid.core.config.CryptographicProviderFactory;
import com.pqc.hybrid.core.config.HybridAlgorithmPair;
import com.pqc.hybrid.core.config.PQCAlgorithm;
import com.pqc.hybrid.core.exception.PQCHybridException;

import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.SecureRandom;
import java.security.spec.ECGenParameterSpec;
import java.util.Objects;
import java.util.logging.Logger;

/** Creates hybrid key pairs (RSA or ECDSA plus ML-DSA). */
public final class HybridKeyGenerator {

    private static final Logger logger = Logger.getLogger(HybridKeyGenerator.class.getName());
    private static final SecureRandom RANDOM = new SecureRandom();

    private HybridKeyGenerator() {
        throw new AssertionError("Cannot instantiate HybridKeyGenerator");
    }

    /**
     * Creates a hybrid key pair with the given algorithms.
     *
     * @throws PQCHybridException if a key can't be created
     */
    public static HybridKeyPair generate(HybridAlgorithmPair algorithmPair) {
        Objects.requireNonNull(algorithmPair, "Algorithm pair cannot be null");
        KeyPair classical = generateClassicalKeyPair(algorithmPair.classicalAlgorithm());
        KeyPair pqc = generatePQCKeyPair(algorithmPair.pqcAlgorithm());
        HybridKeyPair hybridPair = new HybridKeyPair(
                classical.getPublic(), classical.getPrivate(),
                pqc.getPublic(), pqc.getPrivate(),
                algorithmPair.classicalAlgorithm().getAlgorithmName(),
                algorithmPair.pqcAlgorithm().getName());
        logger.fine("Generated hybrid key pair: " + hybridPair.label());
        return hybridPair;
    }

    /**
     * Creates just a classical key pair (RSA or ECDSA).
     *
     * @throws PQCHybridException if the key can't be created
     */
    public static KeyPair generateClassicalKeyPair(ClassicalAlgorithm algorithm) {
        Objects.requireNonNull(algorithm, "Algorithm cannot be null");
        try {
            KeyPairGenerator kpg = keyPairGenerator(algorithm.getAlgorithmName());
            if ("ECDSA".equals(algorithm.getAlgorithmName())) {
                kpg.initialize(new ECGenParameterSpec(curveName(algorithm)), RANDOM);
            } else {
                kpg.initialize(algorithm.getKeySize(), RANDOM);
            }
            return kpg.generateKeyPair();
        } catch (GeneralSecurityException e) {
            throw new PQCHybridException("Classical key generation failed: " + e.getMessage(), e);
        }
    }

    /**
     * Creates just an ML-DSA key pair.
     *
     * @throws PQCHybridException if the key can't be created
     */
    public static KeyPair generatePQCKeyPair(PQCAlgorithm algorithm) {
        Objects.requireNonNull(algorithm, "Algorithm cannot be null");
        try {
            return keyPairGenerator(algorithm.getName()).generateKeyPair();
        } catch (GeneralSecurityException e) {
            throw new PQCHybridException("PQC key generation failed: " + e.getMessage(), e);
        }
    }

    private static KeyPairGenerator keyPairGenerator(String algorithm) throws GeneralSecurityException {
        CryptographicProviderFactory.initialize();
        return KeyPairGenerator.getInstance(algorithm, CryptographicProviderFactory.getProvider());
    }

    private static String curveName(ClassicalAlgorithm algorithm) {
        return switch (algorithm.getKeySize()) {
            case 256 -> "secp256r1";   // P-256
            case 384 -> "secp384r1";   // P-384
            case 521 -> "secp521r1";   // P-521
            default -> throw new IllegalArgumentException("Unsupported ECDSA key size: " + algorithm.getKeySize());
        };
    }
}
