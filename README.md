# pqc-migration-kit-lite

A slimmed-down version of `pqc-migration-kit` (1.0.0-BETA, Java 21, BouncyCastle 1.84).

It creates and checks **hybrid X.509 certificates**: each certificate carries a normal classical
signature (RSA or ECDSA) plus a post-quantum one (ML-DSA, FIPS 204). A certificate is only
accepted if both signatures are valid, unless you choose a looser policy.

The only runtime dependencies are `bcprov-jdk18on` and `bcpkix-jdk18on`. Logging uses
`java.util.logging`.

## Quick start

```java
PQCHybridCertificateAPI api = new PQCHybridCertificateAPI();

// Keys: ECDSA P-256 + ML-DSA-44
HybridKeyPair keys = api.generateHybridKeyPair(128);

// Sign and verify data
byte[] signature = api.signData("hello".getBytes(), keys);
boolean ok = api.verifySignature("hello".getBytes(), signature, keys);

// A small chain: root CA -> end certificate
HybridCertificateAuthority root = api.createRootCA(
        HybridCertificateConfig.builder()
                .withSubjectDN("CN=My Root CA")
                .asCertificateAuthority(true)
                .build(),
        keys);

HybridKeyPair leafKeys = api.generateHybridKeyPair(128);
X509Certificate leaf = api.issueCertificate(root,
        HybridCertificateConfig.builder().withSubjectDN("CN=example.com").build(),
        leafKeys);

// Check the chain (end certificate first, root last)
boolean accepted = api.validateCertificateChain(List.of(leaf, root.getCertificate())).accepted();
```

If your private keys live in an HSM, a token or a KMS, use the `HybridSigner` overloads of
`generateHybridCertificate` and `generateCertificateSigningRequest`: they only need the public
keys and a signer, so the private keys never have to be loaded.

## What was removed compared to `pqc-migration-kit`

- The test suite, test dependencies (JUnit, Mockito, AssertJ, JMH) and the test and publishing
  build plugins.
- The runnable examples, the printing utilities, `build.sh`, `roteiro-de-testes.md` and `.github`.

## API changes compared to `pqc-migration-kit`

The API is smaller, so code written for the full version may need small changes:

- **No setup call.** `PQCHybridCertificateAPI` no longer has `initialize()` or `isInitialized()`.
  Creating the object is enough.
- **Simpler data signatures.** `HybridSignatureStrategy`, `DualSignatureStrategy`,
  `HybridSignaturePair` and `DualSignatureValidator` are gone. A signature is just a `byte[]`
  created and checked by `HybridSignatureManager`. The format hasn't changed:
  `[4-byte classical length][classical signature][ML-DSA signature]`.
- **No deprecated methods.** `validateComprehensive`, `validatePQCSignature`,
  `validateCertificate`, `generateCompleteHybridCertificate` and the others are gone. Use
  `validateCertificateAgainstIssuer` or `validateCertificateChain`.
- **Fewer helper classes.** `X509ExtensionManager`, `AlgorithmOIDRegistry` and the
  `*AlgorithmDefinition` classes were removed.
- **`HybridCertificateConfig`** lost `withIncludePrimarySignature`,
  `withIncludeAlternativeSignature` and `getVersion`, which never did anything. For a
  classical-only certificate, use `generateHybridCertificateWithPQCExtensions(config, keyPair, false)`.
- **Records instead of classes.**
  - `HybridKeyPair` is now a record, so the getters lost their `get` prefix:
    `getClassicalPublicKey()` became `classicalPublicKey()`, `getPQCPrivateKey()` became
    `pqcPrivateKey()`, `getLabel()` became `label()`, and so on.
    `getGenerationTime()` is gone.
  - `HybridCertificateInfo` is also a record: `pqcSignature()`, `pqcAlgorithmOid()`,
    `pqcPublicKey()`, and so on.
- **`CryptographicProviderFactory`** only has `initialize()`, `getProvider()` and
  `validateRequiredAlgorithms()`. You rarely need it, since the library calls it for you.
- **`CertificateExporter`** is now static: `toPEM(obj)`, `writePEM(obj, path)` and
  `writeDER(cert, path)`.
- **Quieter logging.** Normal operations log at `FINE` and failed checks at `WARNING`. Nothing
  logs at `INFO`.

## Documentation

Detailed documentation (in Portuguese) is in [`docs/`](docs/README.md): one document per feature
(how to use it, internal sequence diagram, and the real execution recorded by the functional
tests), one per module (how it is implemented), the theoretical background and known
limitations, and how to run the functional tests.

## Build

```bash
mvn package          # creates target/pqc-hybrid-certificates-lite-1.0.0-BETA.jar
mvn install          # installs it in your local Maven repository
```

```xml
<dependency>
    <groupId>com.pqc.hybrid</groupId>
    <artifactId>pqc-hybrid-certificates-lite</artifactId>
    <version>1.0.0-BETA</version>
</dependency>
```

## License

Apache License 2.0. See `LICENSE` and `NOTICE`.
