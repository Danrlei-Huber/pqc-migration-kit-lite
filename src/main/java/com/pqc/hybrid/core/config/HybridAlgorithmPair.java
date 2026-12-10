package com.pqc.hybrid.core.config;

import java.util.Objects;

/**
 * The two algorithms that make up a hybrid key: one classical (RSA or ECDSA) and one
 * post-quantum (ML-DSA).
 */
public record HybridAlgorithmPair(ClassicalAlgorithm classicalAlgorithm, PQCAlgorithm pqcAlgorithm) {

    /** Neither algorithm may be null. */
    public HybridAlgorithmPair {
        Objects.requireNonNull(classicalAlgorithm, "Classical algorithm cannot be null");
        Objects.requireNonNull(pqcAlgorithm, "PQC algorithm cannot be null");
    }

    /** The classical half. */
    @Override
    public ClassicalAlgorithm classicalAlgorithm() {
        return classicalAlgorithm;
    }

    /** The post-quantum half. */
    @Override
    public PQCAlgorithm pqcAlgorithm() {
        return pqcAlgorithm;
    }

    /** A readable name such as {@code "RSA-2048 + ML-DSA-65"}. */
    public String getDescription() {
        return String.format("%s-%d + %s",
                classicalAlgorithm.getAlgorithmName(),
                classicalAlgorithm.getKeySize(),
                pqcAlgorithm.getName());
    }

    /**
     * Whether both halves have about the same strength. If not, the weaker one sets the real
     * strength of the pair.
     */
    public boolean isSecurityBalanced() {
        int diff = Math.abs(classicalAlgorithm.getSecurityLevel() - pqcAlgorithm.getSecurityLevel());
        return diff <= 64;  // Allow 64-bit difference
    }

    /**
     * The usual pair for a security level: ECDSA P-256 + ML-DSA-44 for 128, P-384 + ML-DSA-65
     * for 192, and P-521 + ML-DSA-87 for 256.
     *
     * @throws IllegalArgumentException for any other level
     */
    public static HybridAlgorithmPair recommended(int securityLevel) {
        return switch (securityLevel) {
            case 128 -> new HybridAlgorithmPair(ClassicalAlgorithm.ECDSA_P256, PQCAlgorithm.ML_DSA_44);
            case 192 -> new HybridAlgorithmPair(ClassicalAlgorithm.ECDSA_P384, PQCAlgorithm.ML_DSA_65);
            case 256 -> new HybridAlgorithmPair(ClassicalAlgorithm.ECDSA_P521, PQCAlgorithm.ML_DSA_87);
            default -> throw new IllegalArgumentException("Unsupported security level: " + securityLevel);
        };
    }

    /**
     * All the ready-made pairs. Careful: not all are balanced. RSA-4096 is only about 152 bits,
     * so with ML-DSA-87 (256 bits) the RSA half is the weak spot. Check
     * {@link #isSecurityBalanced()}, or just use {@link #recommended(int)}.
     */
    public static HybridAlgorithmPair[] allRecommended() {
        return new HybridAlgorithmPair[]{
                new HybridAlgorithmPair(ClassicalAlgorithm.ECDSA_P256, PQCAlgorithm.ML_DSA_44),
                new HybridAlgorithmPair(ClassicalAlgorithm.ECDSA_P384, PQCAlgorithm.ML_DSA_65),
                new HybridAlgorithmPair(ClassicalAlgorithm.ECDSA_P521, PQCAlgorithm.ML_DSA_87),
                new HybridAlgorithmPair(ClassicalAlgorithm.RSA_2048, PQCAlgorithm.ML_DSA_44),
                new HybridAlgorithmPair(ClassicalAlgorithm.RSA_3072, PQCAlgorithm.ML_DSA_65),
                new HybridAlgorithmPair(ClassicalAlgorithm.RSA_4096, PQCAlgorithm.ML_DSA_87)
        };
    }

    @Override
    public String toString() {
        return getDescription();
    }
}
