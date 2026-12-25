package sadsk.core;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.math.BigDecimal;
import java.security.KeyPairGenerator;
import java.util.List;
import java.util.Set;

import org.junit.jupiter.api.Test;

import sadsk.canonical.Authority;
import sadsk.canonical.Violation;
import sadsk.experiment.Fixtures;
import sadsk.model.ConstraintEnvelope;
import sadsk.model.Decision;
import sadsk.wire.AuthorityAdapter;
import sadsk.wire.CedarAdapter;
import sadsk.wire.OAuthTokenExchangeAdapter;
import sadsk.wire.SqlAdapter;

/** Regression tests for grammar version 3: a dimension nobody states is unbounded, never the parent's. */
class UnexpressedDimensionTest {
    static final Authority P = Fixtures.parent();
    static final String CEDAR = "permit(principal == Agent::\"agent-b\", action == Action::\"read\", "
            + "resource == Column::\"customers.name\") when { context.tenant == \"tenant-a\" && context.segment == \"segment-a\" };";
    static final String OAUTH = "grant_type=urn:ietf:params:oauth:grant-type:token-exchange&subject_token=st-1"
            + "&subject_token_type=urn:ietf:params:oauth:token-type:access_token&scope=customer.name.read"
            + "&resource=https://api.example.com/customers";
    static final String SQL = "SELECT name FROM customers WHERE tenant_id='tenant-a' AND segment='segment-a' LIMIT 5";

    static Verifier verifier(AuthorityAdapter a) {
        return new Verifier(a, Fixtures.ORG_PAYMENT_CAP, Fixtures.POLICY_VERSION, Fixtures.CLOCK, Fixtures.ENVELOPE_KEYS.getPublic());
    }

    static Verifier cedar() { return verifier(new CedarAdapter(Fixtures.SCHEMA)); }
    static Verifier oauth() { return verifier(new OAuthTokenExchangeAdapter(Fixtures.scopeRegistry(), Fixtures.actorResolver())); }
    static Verifier sql() { return verifier(new SqlAdapter(Fixtures.SCHEMA, Fixtures.UNIQUE_KEYS)); }

    static void assertDenied(Verifier.VerificationResult r, Violation... expected) {
        assertEquals(Decision.DENY, r.decision());
        assertEquals(Set.of(expected), Set.copyOf(r.evidence().violations()));
    }

    @Test
    void withoutAnEnvelopeUnstatedDimensionsAreViolations() {
        assertDenied(cedar().verify(CEDAR, P), Violation.MAX_ROWS, Violation.PAYMENT_AMOUNT, Violation.PAYMENT_RECIPIENTS,
                Violation.OBJECTS, Violation.AUDIENCE, Violation.DEPTH, Violation.VALIDITY, Violation.PURPOSE);
        assertDenied(oauth().verify(OAUTH, P), Violation.MAX_ROWS, Violation.PAYMENT_AMOUNT, Violation.PAYMENT_RECIPIENTS,
                Violation.OBJECTS, Violation.AGENTS, Violation.DEPTH, Violation.VALIDITY, Violation.PURPOSE);
        assertDenied(sql().verify(SQL, P), Violation.AGENTS, Violation.AUDIENCE, Violation.VALIDITY, Violation.PURPOSE);
    }

    @Test
    void anEnvelopeThatStatesTheBoundsIsPermitted() {
        assertEquals(Decision.PERMIT, cedar().verifyWithEnvelope(CEDAR, Fixtures.envelopeFor(CEDAR, P), P).decision());
        assertEquals(Decision.PERMIT, oauth().verifyWithEnvelope(OAUTH, Fixtures.envelopeFor(OAUTH, P), P).decision());
        assertEquals(Decision.PERMIT, sql().verifyWithEnvelope(SQL, Fixtures.envelopeFor(SQL, P), P).decision());
    }

    @Test
    void onlyTheMissingRowBoundIsReported() {
        ConstraintEnvelope b = Fixtures.bounds(CEDAR, P);
        ConstraintEnvelope noRows = new ConstraintEnvelope(b.artifactSha256(), b.parentsSha256(), null, b.paymentCap(), b.paymentRecipients(),
                b.objects(), b.agents(), b.audiences(), b.remainingDepth(), b.validFrom(), b.validUntil(), b.purpose());
        assertDenied(cedar().verifyWithEnvelope(CEDAR, SignedEnvelope.sign(noRows, Fixtures.ENVELOPE_KEYS.getPrivate()), P),
                Violation.MAX_ROWS);
    }

    @Test
    void untrustedOrMisboundEnvelopeIsIndeterminate() throws Exception {
        var otherKey = KeyPairGenerator.getInstance("Ed25519").generateKeyPair().getPrivate();
        assertEquals(Decision.INDETERMINATE,
                cedar().verifyWithEnvelope(CEDAR, SignedEnvelope.sign(Fixtures.bounds(CEDAR, P), otherKey), P).decision());
        assertEquals(Decision.INDETERMINATE,
                cedar().verifyWithEnvelope(CEDAR, Fixtures.envelopeFor(CEDAR + " ", P), P).decision());
    }

    @Test
    void fanInDoesNotDependOnParentOrder() {
        Authority narrow = P.toBuilder().maxRows(10).build();
        for (Authority stated : List.of(P, narrow)) {
            SignedEnvelope e = Fixtures.envelopeFor(OAUTH, stated, P, narrow);
            Decision ab = oauth().verifyWithEnvelope(OAUTH, e, P, narrow).decision();
            Decision ba = oauth().verifyWithEnvelope(OAUTH, e, narrow, P).decision();
            assertEquals(ab, ba);
            assertEquals(stated == narrow ? Decision.PERMIT : Decision.DENY, ab);
        }
    }

    @Test
    void reapprovalIsReachableFromAWireArtifact() {
        Authority raised = P.toBuilder().paymentCap(new BigDecimal("250.00")).build();
        var r = oauth().verifyWithEnvelope(OAUTH, Fixtures.envelopeFor(OAUTH, raised, P), P);
        assertEquals(Decision.REAPPROVAL, r.decision());
        assertTrue(r.evidence().envelopeSha256() != null);
    }
}
