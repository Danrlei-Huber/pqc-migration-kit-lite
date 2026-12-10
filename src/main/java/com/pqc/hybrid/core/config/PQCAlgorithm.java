package com.pqc.hybrid.core.config;

/**
 * The post-quantum algorithms that can form the second half of a hybrid key. Only ML-DSA
 * (NIST FIPS 204) is supported, in its three sizes.
 */
public enum PQCAlgorithm {

    /** ML-DSA-44 (128-bit), ML-DSA-65 (192-bit) and ML-DSA-87 (256-bit). */
    ML_DSA_44("ML-DSA-44", "2.16.840.1.101.3.4.3.17", 128, 1312),
    ML_DSA_65("ML-DSA-65", "2.16.840.1.101.3.4.3.18", 192, 1952),
    ML_DSA_87("ML-DSA-87", "2.16.840.1.101.3.4.3.19", 256, 2592);

    private final String name;
    private final String oid;
    private final int securityLevel;  // bits of classical equivalent security
    private final int publicKeySize;  // approximate size in bytes

    PQCAlgorithm(String name, String oid, int securityLevel, int publicKeySize) {
        this.name = name;
        this.oid = oid;
        this.securityLevel = securityLevel;
        this.publicKeySize = publicKeySize;
    }

    /** The standard name, e.g. {@code "ML-DSA-65"}. */
    public String getName() {
        return name;
    }

    /** The OID, e.g. {@code "2.16.840.1.101.3.4.3.18"}. */
    public String getOid() {
        return oid;
    }

    /** Strength in bits: 128, 192 or 256. */
    public int getSecurityLevel() {
        return securityLevel;
    }

    /** Public key size in bytes. */
    public int getPublicKeySize() {
        return publicKeySize;
    }

    /** Finds an algorithm by name, e.g. {@code "ML-DSA-65"}. Returns null if none matches. */
    public static PQCAlgorithm fromName(String name) {
        for (PQCAlgorithm algo : values()) {
            if (algo.name.equalsIgnoreCase(name)) {
                return algo;
            }
        }
        return null;
    }

    /** Finds an algorithm by OID. Returns null if none matches. */
    public static PQCAlgorithm fromOid(String oid) {
        for (PQCAlgorithm algo : values()) {
            if (algo.oid.equals(oid)) {
                return algo;
            }
        }
        return null;
    }

}
