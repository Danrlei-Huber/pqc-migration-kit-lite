package com.pqc.hybrid.core.certificate;

import com.pqc.hybrid.core.config.PQCAlgorithm;

import java.util.Collections;
import java.util.EnumSet;
import java.util.Objects;
import java.util.Set;

/**
 * Decides when a hybrid certificate is accepted: must both signatures be valid, or is the
 * classical one enough? It can also limit which ML-DSA sizes are allowed.
 *
 * <p>Both signatures are always checked and reported. The policy only decides which ones count.
 * With {@link Mode#REQUIRE_BOTH}, a certificate whose post-quantum signature is missing, wrong or
 * made with an algorithm that is not allowed is rejected, even if the classical signature is fine.
 *
 * <p>There is no "post-quantum only" mode on purpose: it would need its own rules for which of
 * the classical checks (dates, CA flags, key usage) still apply.
 *
 * @param mode                 which signatures count
 * @param allowedAltAlgorithms the ML-DSA sizes accepted; only used when the post-quantum
 *                             signature counts
 */
public record ValidationPolicy(Mode mode, Set<PQCAlgorithm> allowedAltAlgorithms) {

    /** Which signatures count. */
    public enum Mode {
        /** Both the classical and the post-quantum signatures must be valid. */
        REQUIRE_BOTH,
        /**
         * Only the classical signature counts. The post-quantum result is still reported. Useful
         * early in a migration, before you start requiring the post-quantum signature.
         */
        CLASSICAL_ONLY
    }

    private static final ValidationPolicy STRICT =
            new ValidationPolicy(Mode.REQUIRE_BOTH, EnumSet.allOf(PQCAlgorithm.class));

    private static final ValidationPolicy CLASSICAL_ONLY =
            new ValidationPolicy(Mode.CLASSICAL_ONLY, EnumSet.allOf(PQCAlgorithm.class));

    public ValidationPolicy {
        Objects.requireNonNull(mode, "Mode cannot be null");
        Objects.requireNonNull(allowedAltAlgorithms, "Allowed algorithms cannot be null");
        if (mode == Mode.REQUIRE_BOTH && allowedAltAlgorithms.isEmpty()) {
            throw new IllegalArgumentException(
                    "REQUIRE_BOTH with no allowed alternative algorithm would reject every certificate");
        }
        allowedAltAlgorithms = allowedAltAlgorithms.isEmpty()
                ? Collections.emptySet()
                : Collections.unmodifiableSet(EnumSet.copyOf(allowedAltAlgorithms));
    }

    /** Both signatures must be valid; any ML-DSA size is fine. This is the default. */
    public static ValidationPolicy strict() {
        return STRICT;
    }

    /** Both signatures must be valid, and the post-quantum one must use one of {@code allowed}. */
    public static ValidationPolicy requireBoth(Set<PQCAlgorithm> allowed) {
        return new ValidationPolicy(Mode.REQUIRE_BOTH, allowed);
    }

    /** Only the classical signature counts. */
    public static ValidationPolicy classicalOnly() {
        return CLASSICAL_ONLY;
    }

    /** Whether the post-quantum signature counts. */
    public boolean requiresPqc() {
        return mode == Mode.REQUIRE_BOTH;
    }

    /** Whether this policy accepts post-quantum signatures made with {@code algorithm}. */
    public boolean allowsAltAlgorithm(PQCAlgorithm algorithm) {
        return algorithm != null && allowedAltAlgorithms.contains(algorithm);
    }
}
