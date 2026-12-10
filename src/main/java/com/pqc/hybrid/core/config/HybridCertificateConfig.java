package com.pqc.hybrid.core.config;

import java.math.BigInteger;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;

/**
 * The settings of a certificate you want to create: names, validity, serial number, whether it is
 * a CA, and so on. Create one with {@link #builder()}. Once built it can't be changed.
 */
public final class HybridCertificateConfig {

    private final HybridAlgorithmPair algorithmPair;
    private final String subjectDN;
    private final String issuerDN;
    private final long validityDays;
    private final BigInteger serialNumber;
    private final List<String> subjectAltNames;
    private final boolean certificateAuthority;
    private final int pathLenConstraint;
    private final boolean altSignatureExtensionsCritical;

    private HybridCertificateConfig(Builder builder) {
        this.algorithmPair = builder.algorithmPair;
        this.subjectDN = builder.subjectDN;
        this.issuerDN = builder.issuerDN;
        this.validityDays = builder.validityDays;
        this.serialNumber = builder.serialNumber;
        this.subjectAltNames = List.copyOf(builder.subjectAltNames);
        this.certificateAuthority = builder.certificateAuthority;
        this.pathLenConstraint = builder.pathLenConstraint;
        this.altSignatureExtensionsCritical = builder.altSignatureExtensionsCritical;
    }

    /** The algorithm pair, or null if none was set. */
    public HybridAlgorithmPair getAlgorithmPair() {
        return algorithmPair;
    }

    /** Who the certificate is for, e.g. {@code CN=example.com,O=Example}. */
    public String getSubjectDN() {
        return subjectDN;
    }

    /** Who issues the certificate. */
    public String getIssuerDN() {
        return issuerDN;
    }

    /** How many days the certificate is valid for. */
    public long getValidityDays() {
        return validityDays;
    }

    /** The certificate's serial number. */
    public BigInteger getSerialNumber() {
        return serialNumber;
    }

    /** Extra names for the subject (DNS names or IP addresses). Never null. */
    public List<String> getSubjectAltNames() {
        return subjectAltNames;
    }

    /** Whether the certificate belongs to a CA, i.e. can sign other certificates. */
    public boolean isCertificateAuthority() {
        return certificateAuthority;
    }

    /** How many CA levels may sit below this CA, or {@code -1} for no limit. */
    public int getPathLenConstraint() {
        return pathLenConstraint;
    }

    /**
     * Whether the extensions holding the post-quantum signature are marked critical.
     *
     * <ul>
     *   <li>{@code false} (default): old software that doesn't know these extensions just ignores
     *       them and still accepts the certificate by its classical signature. Good for a gradual
     *       rollout. The downside is that an attacker could strip the post-quantum signature
     *       without anyone noticing, unless the verifier insists on it.</li>
     *   <li>{@code true}: every verifier must understand the extensions, so the post-quantum
     *       signature can't be silently dropped. The downside is that most old software will
     *       reject the certificate.</li>
     * </ul>
     * Which one is right depends on how far along your migration is.
     */
    public boolean isAltSignatureExtensionsCritical() {
        return altSignatureExtensionsCritical;
    }

    /** Builds a {@link HybridCertificateConfig} step by step. */
    public static final class Builder {

        private HybridAlgorithmPair algorithmPair;
        private String subjectDN;
        private String issuerDN;
        private long validityDays = 365;  // default 1 year
        private BigInteger serialNumber;
        private List<String> subjectAltNames = new ArrayList<>();
        private boolean certificateAuthority = false;
        private int pathLenConstraint = -1;
        // Default: non-critical => RFC 5280 legacy verifiers ignore the hybrid extensions and
        // still accept the certificate by its classical signature (backward-compatible rollout).
        private boolean altSignatureExtensionsCritical = false;

        public Builder() {
        }

        /**
         * Sets the algorithm pair. Optional and for information only: the signing algorithms
         * really come from the keys or the {@link com.pqc.hybrid.core.certificate.HybridSigner}.
         */
        public Builder withAlgorithmPair(HybridAlgorithmPair pair) {
            this.algorithmPair = Objects.requireNonNull(pair, "Algorithm pair cannot be null");
            return this;
        }

        /** Sets who the certificate is for, e.g. {@code CN=example.com,O=Example}. Required. */
        public Builder withSubjectDN(String dn) {
            this.subjectDN = Objects.requireNonNull(dn, "Subject DN cannot be null");
            return this;
        }

        /** Sets who issues the certificate. Defaults to the subject (self-signed). */
        public Builder withIssuerDN(String dn) {
            this.issuerDN = Objects.requireNonNull(dn, "Issuer DN cannot be null");
            return this;
        }

        /** Sets how many days the certificate is valid for. */
        public Builder withValidityDays(long days) {
            this.validityDays = days;
            return this;
        }

        /** Sets the serial number. If you don't, a random one is used. */
        public Builder withSerialNumber(BigInteger serial) {
            this.serialNumber = serial;
            return this;
        }

        /**
         * Sets extra names for the subject. IP addresses are recognised automatically; anything
         * else is treated as a DNS name.
         */
        public Builder withSubjectAltNames(List<String> names) {
            this.subjectAltNames = new ArrayList<>(Objects.requireNonNull(names, "names cannot be null"));
            return this;
        }

        /** Marks the certificate as a CA, so it can sign other certificates and CRLs. */
        public Builder asCertificateAuthority(boolean isCA) {
            this.certificateAuthority = isCA;
            return this;
        }

        /** Limits how many CA levels may sit below this one. Also marks it as a CA. */
        public Builder withPathLenConstraint(int pathLen) {
            this.pathLenConstraint = pathLen;
            this.certificateAuthority = true;
            return this;
        }

        /**
         * Marks the post-quantum extensions as critical. Leave it off (the default) while old
         * software still needs to accept the certificate; turn it on once every verifier
         * understands hybrid certificates. See
         * {@link HybridCertificateConfig#isAltSignatureExtensionsCritical()} for the trade-off.
         */
        public Builder withAltSignatureExtensionsCritical(boolean critical) {
            this.altSignatureExtensionsCritical = critical;
            return this;
        }

        /** Creates the configuration. Fails if a required value is missing or invalid. */
        public HybridCertificateConfig build() {
            // algorithmPair is optional descriptive metadata: the certificate/CSR builders never
            // read it (the signers carry their own AlgorithmIdentifier). It is therefore not
            // required, so the external-signer flow needs no extra setup.
            Objects.requireNonNull(subjectDN, "Subject DN is required");

            // issuerDN is optional: when absent the certificate is self-issued (issuer = subject).
            // For CA-issued certificates the issuer identity comes from the CA certificate.
            if (issuerDN == null) {
                issuerDN = subjectDN;
            }

            if (serialNumber == null) {
                serialNumber = new BigInteger(160, new SecureRandom());
            }

            return new HybridCertificateConfig(this);
        }
    }

    /** Starts a new configuration. */
    public static Builder builder() {
        return new Builder();
    }

    /** Starts a new configuration with the usual algorithm pair for a security level (128, 192 or 256). */
    public static Builder builderWithRecommendedAlgorithms(int securityLevel) {
        return new Builder()
                .withAlgorithmPair(HybridAlgorithmPair.recommended(securityLevel));
    }

    @Override
    public String toString() {
        return String.format("HybridCertificateConfig{" +
                        "algorithms=%s, subject=%s, issuer=%s, validity=%d days}",
                (algorithmPair == null ? "n/a" : algorithmPair.getDescription()),
                subjectDN, issuerDN, validityDays);
    }
}
