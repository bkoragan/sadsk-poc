package sadsk.core;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.math.BigDecimal;
import java.time.Instant;
import java.util.List;

import org.junit.jupiter.api.Test;

import sadsk.canonical.Authority;
import sadsk.experiment.Fixtures;
import sadsk.model.ConstraintEnvelope;
import sadsk.model.Decision;
import sadsk.model.ReapprovalGrant;

/** The parents a decision is made against are exactly those the issuer named. */
class ParentBindingTest {
    static final Authority P = Fixtures.parent();
    static final Authority NARROW = P.toBuilder().maxRows(3).build();
    static final String SQL = UnexpressedDimensionTest.SQL;
    static final String OAUTH = UnexpressedDimensionTest.OAUTH;

    static final Verifier V = UnexpressedDimensionTest.sql();

    @Test
    void leavingOutTheNarrowerParentIsNotPermitted() {
        SignedEnvelope e = Fixtures.envelopeFor(SQL, P, P, NARROW);
        assertEquals(Decision.DENY, V.verifyWithEnvelope(SQL, e, P, NARROW).decision());
        assertEquals(Decision.INDETERMINATE, V.verifyWithEnvelope(SQL, e, P).decision());
    }

    @Test
    void presentingAnotherOrAnAdditionalParentIsNotPermitted() {
        SignedEnvelope e = Fixtures.envelopeFor(SQL, NARROW, NARROW);
        assertEquals(Decision.INDETERMINATE, V.verifyWithEnvelope(SQL, e, P).decision());
        assertEquals(Decision.INDETERMINATE, V.verifyWithEnvelope(SQL, e, NARROW, P).decision());
    }

    @Test
    void parentOrderAndRepetitionDoNotMatter() {
        SignedEnvelope e = Fixtures.envelopeFor(SQL, P, P, Fixtures.parent().toBuilder().maxRows(50).build());
        Authority fifty = P.toBuilder().maxRows(50).build();
        assertEquals(Decision.PERMIT, V.verifyWithEnvelope(SQL, e, P, fifty).decision());
        assertEquals(Decision.PERMIT, V.verifyWithEnvelope(SQL, e, fifty, P, fifty).decision());
    }

    @Test
    void withoutNamedParentsNothingIsPermitted() {
        ConstraintEnvelope b = Fixtures.bounds(SQL, P);
        SignedEnvelope unnamed = SignedEnvelope.sign(new ConstraintEnvelope(b.artifactSha256(), null, b.maxRows(), b.paymentCap(),
                b.paymentRecipients(), b.objects(), b.agents(), b.audiences(), b.remainingDepth(), b.validFrom(), b.validUntil(),
                b.purpose()), Fixtures.ENVELOPE_KEYS.getPrivate());
        assertEquals(Decision.INDETERMINATE, V.verifyWithEnvelope(SQL, unnamed, P).decision());
    }

    @Test
    void theParentListIsCoveredByTheSignature() {
        SignedEnvelope genuine = Fixtures.envelopeFor(SQL, P, P, NARROW);
        SignedEnvelope edited = new SignedEnvelope(Fixtures.envelopeFor(SQL, P, P).envelope(), genuine.signature());
        assertEquals(Decision.INDETERMINATE, V.verifyWithEnvelope(SQL, edited, P).decision());
    }

    @Test
    void chainVerifierResolvesOnlyRootsAndPermittedHops() {
        Verifier oauth = UnexpressedDimensionTest.oauth();
        Authority stated = P.toBuilder().maxRows(20).build();
        SignedEnvelope first = Fixtures.envelopeFor(OAUTH, stated, P);
        ChainVerifier chain = new ChainVerifier(List.of(P));
        var hop = chain.verify(oauth, OAUTH, first);
        assertEquals(Decision.PERMIT, hop.decision());
        SignedEnvelope second = Fixtures.envelopeFor(SQL, stated, hop.normalizedChild());
        assertEquals(Decision.PERMIT, chain.verify(V, SQL, second).decision());
        // The same envelope is refused by a verifier that has not permitted the first hop.
        var r = new ChainVerifier(List.of(P)).verify(V, SQL, second);
        assertEquals(Decision.INDETERMINATE, r.decision());
        assertNotNull(r.evidence().artifactSha256());
    }

    @Test
    void anApprovalCannotSwapTheParents() {
        Authority raised = P.toBuilder().paymentCap(new BigDecimal("250.00")).build();
        Verifier oauth = UnexpressedDimensionTest.oauth();
        var pending = oauth.verifyWithEnvelope(OAUTH, Fixtures.envelopeFor(OAUTH, raised, P), P);
        ReapprovalGrant g = new ReapprovalGrant("g-1", "alice", "finance-approver", new BigDecimal("250.00"), Instant.parse("2026-12-08T00:00:00Z"));
        assertThrows(IllegalArgumentException.class, () -> oauth.reapprove(pending, g, true, NARROW));
        assertEquals(Decision.PERMIT, oauth.reapprove(pending, g, true, P).decision());
    }

    @Test
    void envelopeRowsApplyOnlyToSelectAndOnlyWhenEnabled() {
        var capped = UnexpressedDimensionTest.verifier(new sadsk.wire.SqlAdapter(Fixtures.SCHEMA, Fixtures.UNIQUE_KEYS, true));
        String scope = " WHERE tenant_id='tenant-a' AND segment='segment-a'";
        String select = "SELECT name FROM customers" + scope;
        String update = "UPDATE customers SET email='x'" + scope;
        assertEquals(Decision.DENY, V.verifyWithEnvelope(select, Fixtures.envelopeFor(select, P), P).decision());
        assertEquals(Decision.PERMIT, capped.verifyWithEnvelope(select, Fixtures.envelopeFor(select, P), P).decision());
        assertEquals(Decision.DENY, capped.verifyWithEnvelope(update, Fixtures.envelopeFor(update, P), P).decision());
    }
}
