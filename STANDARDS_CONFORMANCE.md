# Standards Conformance and Trust Boundary

## Authoritative bases used

- OAuth 2.0 Token Exchange: RFC 8693
- JWT Profile for OAuth 2.0 Access Tokens: RFC 9068
- OAuth 2.0 Rich Authorization Requests: RFC 9396
- OAuth 2.0 Demonstrating Proof-of-Possession: RFC 9449
- Cedar policy language: Cedar language specification
- SQL: the declared dialect and ISO/IEC 9075 grammar/semantics

## Conformance vs. containment

A standards conformance test establishes only that an accepted representation is parsed according to the applicable published grammar or protocol rules. It does not establish tool implementation equivalence or administrator metadata correctness.

A containment decision requires both:

1. conformance of the normalized representation; and
2. evidence that tool, schema, database, and source metadata are authentic and complete for the supported authority dimensions.

## Unknown and unsupported values

Unknown scopes, authorization-detail types, MCP tools or effects, Cedar restrictions, SQL constructs, and dialect features return INDETERMINATE. They are never inferred as narrowed or broadened authority.

## Adapter acceptance requirements

Every accepted adapter grammar must have:

- positive and negative conformance vectors;
- wildcard and omitted-value vectors;
- alias and encoding vectors;
- an independent oracle or authority ground truth;
- a versioned implementation and test set;
- administrator approval of external metadata;
- explicit unsupported-construction coverage;
- evidence that permit decisions correspond to containment in the canonical model.

## Implemented vectors (grammar 3.0.0)

| Adapter (grammar version) | Normative basis | Vectors | Location |
|---|---|---|---|
| oauth-rfc8693-token-exchange 3.0.0 | RFC 8693 s2.1, RFC 6749 s3.3, RFC 8707; RFC 9396 rejected | 31 | src/test/resources/vectors/oauth.tsv |
| cedar-permit-constrained-subset 3.0.0 | Cedar policy grammar (permit subset) | 30 | src/test/resources/vectors/cedar.tsv |
| sql-iso9075-core-subset 3.0.0 | ISO/IEC 9075 core subset; H2 2.3.232 round trip | 45 | src/test/resources/vectors/sql.tsv |

Every suite covers positive, negative, wildcard, omitted, alias, encoding and unsupported categories (enforced by `ConformanceVectorTest`). Expected decisions and exact normalized authorities are hand-authored. Accepted SQL vectors are additionally executed in H2 (`SqlRoundTripTest`). Accepted Cedar vectors are additionally evaluated by the Cedar engine (`ChainExperiment.checkCedarAdapter`).

MCP: no MCP tool-effect adapter exists.

Run: see README.txt.

## Deployment condition

The SADSK model-containment theorem is applicable only while all adapter, authentication, metadata, envelope-enforcement, and enforcement-point premises are satisfied. A failure in any premise suspends the deployment guarantee.

