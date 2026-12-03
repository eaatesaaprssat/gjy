# Unified JCA/JCE rules

`JavaCryptographicArchitecture/` is the single active rule set for standard
`java.security.*` and `javax.crypto.*` APIs. It incorporates the former
`BouncyCastle-JCA` algorithm profiles. The adapter reports these findings as
`SAST-JCA` and does not load a second BC-JCA scan.

Common EVENTS, ORDER, argument checks and predicates apply once per standard
API. String-named provider overloads bind `providerName`; provider-object
overloads bind `providerObject`. Explicit known provider names select additional
algorithm constraints. Unspecified, custom and object providers use the common
algorithm baseline because their runtime identity is not established statically.
These profiles express the project's assessment policy, not a complete runtime
capability catalogue for every version of a provider.

The common baseline includes BC algorithm variants while retaining key-size,
source, mode, padding and initialization checks. SM3 digests and SM4 Cipher/KeyGenerator/SecretKeySpec calls use the standard JCA wrapper; SM4 ECB and non-128-bit SM4 keys are rejected. RSA NoPadding remains rejected
as in the former BC-JCA profile. TLS retains the JCA TLS 1.2/1.3 baseline. The BC
KeyAgreement named-key derivation path requires an explicitly named BC provider;
raw-secret derivation remains available for standard JCA callers.

`BouncyCastle/` continues to model direct low-level BC API calls.
`../commercial/` retains SM2/SM3/SM4 and other commercial-cryptography rules.
Shared predicate helper rules used by those separate scans remain in place.

The original JCA and BC-JCA inputs were backed up before the consolidation in
`.analysis-work/jca-unification/original-rules.zip` at the project root.

Validation uses `JcaRuleSelectionTest` in the system module plus the native
scanner probes and results under `.analysis-work/jca-unification/`.
