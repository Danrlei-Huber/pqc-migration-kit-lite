package com.pqc.hybrid.core.config;

import com.pqc.hybrid.core.exception.AlgorithmNotSupportedException;

import java.security.Key;
import java.security.interfaces.ECKey;
import java.security.interfaces.RSAKey;
import java.util.Objects;

/**
 * The classical algorithms (RSA and ECDSA) that can form the classical half of a hybrid key.
 */
public enum ClassicalAlgorithm {
    
    /** RSA with a 2048-bit key. */
    RSA_2048("RSA", 2048, "1.2.840.113549.1.1.1", "SHA256withRSA", 112),
    
    /** RSA with a 3072-bit key. */
    RSA_3072("RSA", 3072, "1.2.840.113549.1.1.1", "SHA256withRSA", 128),
    
    /** RSA with a 4096-bit key. */
    RSA_4096("RSA", 4096, "1.2.840.113549.1.1.1", "SHA512withRSA", 152),

    /** ECDSA on the P-256 curve. */
    ECDSA_P256("ECDSA", 256, "1.2.840.10045.2.1", "SHA256withECDSA", 128),
    
    /** ECDSA on the P-384 curve. */
    ECDSA_P384("ECDSA", 384, "1.2.840.10045.2.1", "SHA384withECDSA", 192),
    
    /** ECDSA on the P-521 curve. */
    ECDSA_P521("ECDSA", 521, "1.2.840.10045.2.1", "SHA512withECDSA", 256);

    private final String algorithmName;
    private final int keySize;        // in bits
    private final String oid;
    private final String signatureAlgorithm;  // for signature operations
    /**
     * Strength in bits, following NIST SP 800-57: RSA-2048 is 112, RSA-3072 is 128 and RSA-4096
     * is about 152 (not 192). The P-256, P-384 and P-521 curves give 128, 192 and 256.
     */
    private final int securityLevel;

    ClassicalAlgorithm(String algorithmName, int keySize, String oid, 
                       String signatureAlgorithm, int securityLevel) {
        this.algorithmName = algorithmName;
        this.keySize = keySize;
        this.oid = oid;
        this.signatureAlgorithm = signatureAlgorithm;
        this.securityLevel = securityLevel;
    }

    /** {@code "RSA"} or {@code "ECDSA"}. */
    public String getAlgorithmName() {
        return algorithmName;
    }

    /** Key size in bits. */
    public int getKeySize() {
        return keySize;
    }

    /** The OID of the key type (the same for every RSA size, and for every curve). */
    public String getOid() {
        return oid;
    }

    /** The name to pass to {@code java.security.Signature}, e.g. {@code SHA256withECDSA}. */
    public String getSignatureAlgorithm() {
        return signatureAlgorithm;
    }

    /** Strength in bits (see the note on the field). */
    public int getSecurityLevel() {
        return securityLevel;
    }

    /** Finds an algorithm by name ({@code "RSA"}, {@code "ECDSA"}) and key size. Returns null if none matches. */
    public static ClassicalAlgorithm fromNameAndSize(String algorithmName, int keySize) {
        for (ClassicalAlgorithm algo : values()) {
            if (algo.algorithmName.equalsIgnoreCase(algorithmName) && algo.keySize == keySize) {
                return algo;
            }
        }
        return null;
    }

    /** Finds every algorithm with this OID. There can be several, one per key size. */
    public static ClassicalAlgorithm[] fromOid(String oid) {
        return java.util.Arrays.stream(values())
                .filter(algo -> algo.oid.equals(oid))
                .toArray(ClassicalAlgorithm[]::new);
    }

    /**
     * Works out which algorithm a key belongs to by looking at the key itself (its RSA size or
     * its curve). Works with public and private keys.
     *
     * @return the algorithm, or null if the key is not one we support
     */
    public static ClassicalAlgorithm fromKey(Key key) {
        Objects.requireNonNull(key, "Key cannot be null");
        if (key instanceof ECKey ecKey) {
            return fromNameAndSize("ECDSA", ecKey.getParams().getCurve().getField().getFieldSize());
        }
        if (key instanceof RSAKey rsaKey) {
            return fromNameAndSize("RSA", rsaKey.getModulus().bitLength());
        }
        return null;
    }

    /**
     * Picks the signature algorithm that fits the key, e.g. {@code SHA384withECDSA} for a P-384
     * key. Use this instead of hard-coding one, so a strong key isn't paired with a weaker hash.
     *
     * @throws AlgorithmNotSupportedException if the key is not one of the supported RSA or ECDSA keys
     */
    public static String getSignatureAlgorithmForKey(Key key) {
        ClassicalAlgorithm algo = fromKey(key);
        if (algo == null) {
            throw new AlgorithmNotSupportedException(describeKey(key),
                    "supported classical keys are RSA-2048/3072/4096 and ECDSA P-256/P-384/P-521");
        }
        return algo.signatureAlgorithm;
    }

    /** Describes a key for error messages without showing any of its bytes. */
    private static String describeKey(Key key) {
        if (key instanceof ECKey ecKey) {
            return "ECDSA-" + ecKey.getParams().getCurve().getField().getFieldSize();
        }
        if (key instanceof RSAKey rsaKey) {
            return "RSA-" + rsaKey.getModulus().bitLength();
        }
        return String.valueOf(key.getAlgorithm());
    }

}
