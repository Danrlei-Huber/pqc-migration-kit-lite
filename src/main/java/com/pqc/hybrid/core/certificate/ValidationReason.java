package com.pqc.hybrid.core.certificate;

import java.util.Objects;

/**
 * One reason why a certificate or chain was rejected.
 *
 * @param code       what went wrong; safe to compare against in code
 * @param chainIndex which certificate it was about (0 = the end certificate, which is also the
 *                   value for a single certificate); -1 if it isn't about one certificate
 * @param detail     a human-readable explanation; its wording may change
 */
public record ValidationReason(Code code, int chainIndex, String detail) {

    /** The kinds of problems a validation can report. */
    public enum Code {
        /** Something classical failed: the signature, the dates, the CA rules, and so on. */
        CLASSICAL_PATH_INVALID,
        /** The certificate is missing some or all of the post-quantum extensions. */
        ALT_EXTENSIONS_MISSING,
        /** The post-quantum signature is wrong (it doesn't match the issuer's ML-DSA key). */
        ALT_SIGNATURE_INVALID,
        /** The post-quantum algorithm is unknown or not allowed by the policy. */
        ALT_ALGORITHM_NOT_ALLOWED,
        /** The issuer's certificate has no ML-DSA key we can use. */
        ISSUER_ALT_KEY_MISSING,
        /** The certificate's issuer name doesn't match the name in the issuer's certificate. */
        ISSUER_NAME_MISMATCH
    }

    public ValidationReason {
        Objects.requireNonNull(code, "Code cannot be null");
        detail = (detail == null) ? "" : detail;
    }

    @Override
    public String toString() {
        return code + "@" + chainIndex + (detail.isEmpty() ? "" : " (" + detail + ")");
    }
}
