SADSK - Semantic Authority Delegation Safety Kernel (3.0.0 draft)
================================================================

Verifies whether an OAuth token exchange request, a Cedar permit policy or a SQL statement stays
within every grant it derives from. A dimension that neither the artifact nor a signed constraint
envelope states is unbounded; it is never copied from the parent.

Run (JDK 17, or add -Pjdk=21 to use JDK 21; the first build needs network access)
    ./gradlew test                  unit, property and conformance tests
    ./gradlew wireExperiment        5,000 SQL statements against H2
    ./gradlew postgresBaseline -Ppg='jdbc:postgresql://127.0.0.1:5432/postgres?user=postgres'
                                    the same statements under PostgreSQL column grants and row-level
                                    security. Use a scratch server: it drops and creates "customers".
    ./gradlew sqlRandomTest         40,000 random SQL statements against the SQL adapter and H2
    ./gradlew chainExperiment       5,000 delegation chains
    ./gradlew parentListExperiment  5,000 chains in which an attacker chooses the parents shown

The chain study reads the Cedar engine's answers from results/cedar_engine_answers.txt. To
regenerate them:
    ./gradlew chainPolicies && (cd cedar && npm install) && node cedar/evaluate.mjs results
    ./gradlew parentListPolicies && node cedar/evaluate.mjs results/parent_list

    ./gradlew releaseExperiment     rows the database returns when the last row bound is missing
    ./gradlew workedExample         the example of Section 1.2, all ten dimensions of every step

Optional comparison with Keycloak 26.8.4 on a scratch server (setup in keycloak/evaluate.mjs):
    ./gradlew exchangePairs && node keycloak/evaluate.mjs results

Computed envelopes (core/Coverage.java): the weakest bounds that make an artifact safe, given what the
enforcement point can bound, or the dimensions that nothing covers.
    ./gradlew coverageExperiment    the chain study without handwritten envelopes

End-to-end study with Keycloak, the Cedar engine and PostgreSQL: see e2e/README.txt.

Results of this version are in results/. Decisions are deterministic (fixed seeds); times are not.
results/v2.0.0/ holds the earlier measurements, made before envelopes existed.

The signed envelope also names every parent by hash. Nothing is permitted against another list.
results/row_bound_* holds the variant in which a SELECT without LIMIT uses the envelope's row bound.

Trust premises: the enforcement point applies every bound in the envelope, the issuer names every
parent, and the authorization server issues no more than the token request asks for (the OAuth adapter
reads the request; the gateway of the end-to-end study also compares the scopes of the issued token).
