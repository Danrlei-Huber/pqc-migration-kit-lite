package com.pqc.hybrid.core.config;

import com.pqc.hybrid.core.exception.PQCHybridException;
import org.bouncycastle.jce.provider.BouncyCastleProvider;

import java.security.Provider;
import java.security.Security;
import java.util.Arrays;
import java.util.List;
import java.util.logging.Logger;

/**
 * Makes BouncyCastle available to Java, so ML-DSA and the classical algorithms work through the
 * usual {@code Signature} and {@code KeyPairGenerator} classes. The library calls
 * {@link #initialize()} wherever it is needed, so you don't have to.
 */
public final class CryptographicProviderFactory {

    private static final Logger logger = Logger.getLogger(CryptographicProviderFactory.class.getName());
    private static final String BOUNCY_CASTLE_PROVIDER_NAME = BouncyCastleProvider.PROVIDER_NAME;
    private static volatile boolean initialized = false;

    private CryptographicProviderFactory() {
        throw new AssertionError("Cannot instantiate CryptographicProviderFactory");
    }

    /** Registers BouncyCastle. Safe to call many times and from many threads; it only happens once. */
    public static void initialize() {
        if (initialized) {
            return;
        }
        synchronized (CryptographicProviderFactory.class) {
            if (!initialized) {
                Security.addProvider(new BouncyCastleProvider());  // no-op if already registered
                initialized = true;
                logger.fine("BouncyCastle provider initialized");
            }
        }
    }

    /**
     * Returns the BouncyCastle provider, registering it first if needed.
     *
     * @throws PQCHybridException if it still can't be found
     */
    public static Provider getProvider() {
        initialize();
        Provider provider = Security.getProvider(BOUNCY_CASTLE_PROVIDER_NAME);
        if (provider == null) {
            throw new PQCHybridException("BouncyCastle provider not found in security provider list");
        }
        return provider;
    }

    /**
     * Makes sure every ML-DSA size can be used to create keys and sign.
     *
     * @throws PQCHybridException if one can't
     */
    public static void validateRequiredAlgorithms() {
        Provider provider = getProvider();
        List<String> unavailable = Arrays.stream(PQCAlgorithm.values())
                .map(PQCAlgorithm::getName)
                .filter(name -> provider.getService("Signature", name) == null
                        || provider.getService("KeyPairGenerator", name) == null)
                .toList();
        if (!unavailable.isEmpty()) {
            throw new PQCHybridException("Required PQC algorithms not available: " + unavailable);
        }
    }
}
