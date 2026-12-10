package com.pqc.hybrid.core.certificate;

import com.pqc.hybrid.core.config.ClassicalAlgorithm;
import com.pqc.hybrid.core.config.CryptographicProviderFactory;
import com.pqc.hybrid.core.keygen.HybridKeyPair;
import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.operator.OperatorCreationException;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;

import java.util.Objects;

/**
 * The two signers used to sign a hybrid certificate or CSR: one classical and, optionally, one
 * ML-DSA.
 *
 * <p>They are BouncyCastle {@link ContentSigner}s, so the private keys can be anywhere: in
 * memory, in an HSM or token, or behind a remote signing service.
 *
 * <p>Without the ML-DSA signer, you get a plain classical certificate or CSR.
 *
 * @param classical the classical signer; required
 * @param pqc       the ML-DSA signer, or null for classical-only
 */
public record HybridSigner(ContentSigner classical, ContentSigner pqc) {

    public HybridSigner {
        Objects.requireNonNull(classical, "Classical ContentSigner cannot be null");
    }

    /** A signer with both halves. */
    public static HybridSigner of(ContentSigner classical, ContentSigner pqc) {
        return new HybridSigner(classical, pqc);
    }

    /** A signer with only the classical half. */
    public static HybridSigner classicalOnly(ContentSigner classical) {
        return new HybridSigner(classical, null);
    }

    /** Whether there is an ML-DSA signer. */
    public boolean hasPqc() {
        return pqc != null;
    }

    /**
     * Creates signers from a key pair in memory. The classical algorithm is chosen to fit the key
     * (a P-384 key signs with SHA-384, for example).
     *
     * @param includePqc false to leave out the ML-DSA signer
     */
    static HybridSigner fromKeyPair(HybridKeyPair keyPair, boolean includePqc)
            throws OperatorCreationException {
        CryptographicProviderFactory.initialize();
        ContentSigner classical = new JcaContentSignerBuilder(
                ClassicalAlgorithm.getSignatureAlgorithmForKey(keyPair.classicalPublicKey()))
                .setProvider("BC")
                .build(keyPair.classicalPrivateKey());
        ContentSigner pqc = includePqc
                ? new JcaContentSignerBuilder(keyPair.pqcAlgorithm())
                        .setProvider("BC")
                        .build(keyPair.pqcPrivateKey())
                : null;
        return new HybridSigner(classical, pqc);
    }
}
