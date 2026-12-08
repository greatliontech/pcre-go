# Specifications

This directory holds the normative specification corpus for `pcre-go`, compiled and verified by `stipulator`.

- [Compatibility and Target Profile](compatibility.md): Pinned PCRE2 `10.49` and Unicode `17.0.0` reference target, byte and UTF-8 character modes, newline and `\R` conventions, custom 8-bit character tables, two-pass compilation error precedence, and structured error classifications.
- [Compilation and Pattern Metadata](compilation.md): Compilation resource policies, cancellation, three-stage compilation model, auto-possessification and study precomputing, immutable compiled patterns, semantic metadata, auxiliary pattern conversion, and absence of implicit global caches or binary serialization.
- [Matching, Iteration, Splitting, and Substitution](matching.md): Subject handling, execution resource policies and pattern-embedded `(*LIMIT_*)` directives, Boolean and structured match queries, lazy and eager iteration, partial matching, alternative DFA matching, callouts, splitting, substitution, standalone template expansion, and literal quoting.
- [Verification and Performance](verification.md): Isolated native PCRE2 `10.49` oracle module, upstream `testinput` conformance, forced-strategy verification, differential fuzzing, root-module benchmark workloads, and cross-engine comparison benchmarks.
