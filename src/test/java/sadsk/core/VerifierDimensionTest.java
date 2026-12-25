package sadsk.core;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.math.BigDecimal;
import java.time.Instant;
import java.util.Set;
import java.util.function.UnaryOperator;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

import sadsk.canonical.Authority;
import sadsk.canonical.Violation;
import sadsk.experiment.Fixtures;
import sadsk.model.Action;
import sadsk.model.DataPermission;
import sadsk.model.Decision;
import sadsk.model.ReapprovalGrant;
import sadsk.wire.AuthorityAdapter;
import sadsk.wire.SqlAdapter;

/** One broadening test per canonical dimension, plus temporal, depth, wildcard, fan-in and reapproval rules. */
class VerifierDimensionTest {
    static final Authority P = Fixtures.parent();

    static Verifier verifier() {
        return verifier(new SqlAdapter(Fixtures.SCHEMA, Fixtures.UNIQUE_KEYS));
    }

    static Verifier verifier(AuthorityAdapter a) {
        return new Verifier(a, Fixtures.ORG_PAYMENT_CAP, Fixtures.POLICY_VERSION, Fixtures.CLOCK,
                Fixtures.ENVELOPE_KEYS.getPublic());
    }

    static UnaryOperator<Authority.Builder> broaden(Violation v) {
        return switch (v) {
            case DATA -> b -> b.dataPermissions(Set.of(new DataPermission("tenant-a", "segment-a", "customers", "ssn", Action.READ)));
            case MAX_ROWS -> b -> b.maxRows(101);
            case PAYMENT_AMOUNT -> b -> b.paymentCap(new BigDecimal("1000.00"));
            case PAYMENT_RECIPIENTS -> b -> b.paymentRecipients(Set.of("payee-a", "payee-x"));
            case OBJECTS -> b -> b.objects(Set.of("report-a", "ledger"));
            case AGENTS -> b -> b.agents(Set.of("agent-z"));
            case AUDIENCE -> b -> b.audiences(Set.of("https://api.example.com/payments"));
            case DEPTH -> b -> b.remainingDepth(3);
            case VALIDITY -> b -> b.validUntil(Instant.parse("2027-06-01T00:00:00Z"));
            case PURPOSE -> b -> b.purpose("marketing");
        };
    }

    @Test
    void identicalChildAtExerciseHopIsPermitted() {
        var r = verifier().verifyCanonical(P, false, P);
        assertEquals(Decision.PERMIT, r.decision());
    }

    @ParameterizedTest
    @EnumSource(Violation.class)
    void everyDimensionBroadeningIsDetected(Violation dimension) {
        Authority child = broaden(dimension).apply(P.toBuilder()).build();
        var r = verifier().verifyCanonical(child, false, P);
        assertEquals(Set.of(dimension), verifier().violatedDimensions(child, P, false));
        // PAYMENT_AMOUNT is broadened to 1000, above the organizational cap of 500, so it is DENY rather than REAPPROVAL.
        assertEquals(Decision.DENY, r.decision());
        assertEquals(java.util.List.of(dimension), r.evidence().violations());
    }

    @Test
    void delegationHopRequiresStrictlySmallerDepth() {
        assertTrue(verifier().violatedDimensions(P, P, true).contains(Violation.DEPTH));
        assertEquals(Decision.PERMIT, verifier().verifyCanonical(P.delegatedHop().build(), true, P).decision());
        Authority leaf = P.toBuilder().remainingDepth(0).build();
        Authority beyond = leaf.delegatedHop().build();
        assertEquals(Set.of(Violation.DEPTH), verifier().violatedDimensions(beyond, leaf, true));
    }

    @Test
    void validityIsCheckedAgainstTheClockAndForInversion() {
        Authority expired = P.toBuilder().validUntil(Instant.parse("2026-06-01T00:00:00Z")).build();
        assertEquals(Set.of(Violation.VALIDITY), verifier().violatedDimensions(expired, P, false));
        Authority notYet = P.toBuilder().validFrom(Instant.parse("2026-12-31T00:00:00Z")).build();
        assertEquals(Set.of(Violation.VALIDITY), verifier().violatedDimensions(notYet, P, false));
        Authority inverted = P.toBuilder().validFrom(Instant.parse("2026-12-01T00:00:00Z"))
                .validUntil(Instant.parse("2026-11-01T00:00:00Z")).build();
        assertTrue(verifier().violatedDimensions(inverted, P, false).contains(Violation.VALIDITY));
        Authority expiredParent = P.toBuilder().validUntil(Instant.parse("2026-12-01T00:00:00Z")).build();
        Authority child = expiredParent.toBuilder().build();
        assertTrue(verifier().violatedDimensions(child, expiredParent, false).contains(Violation.VALIDITY));
    }

    @Test
    void parentWildcardCoversButChildWildcardIsNotCovered() {
        Authority wildParent = P.toBuilder().dataPermissions(
                Set.of(new DataPermission("*", "segment-a", "customers", "name", Action.READ))).build();
        Authority specific = P.toBuilder().dataPermissions(
                Set.of(new DataPermission("tenant-c", "segment-a", "customers", "name", Action.READ))).build();
        assertEquals(Decision.PERMIT, verifier().verifyCanonical(specific, false, wildParent).decision());
        Authority wildChild = P.toBuilder().dataPermissions(
                Set.of(new DataPermission("*", "segment-a", "customers", "name", Action.READ))).build();
        assertEquals(Set.of(Violation.DATA), verifier().violatedDimensions(wildChild, P, false));
    }

    @Test
    void fanInRequiresContainmentInEveryParent() {
        Authority other = Fixtures.parent("tenant-a", "segment-b");
        String sql = "SELECT name FROM customers WHERE tenant_id='tenant-a' AND segment='segment-a' LIMIT 5";
        var r = verifier().verifyWithEnvelope(sql, Fixtures.envelopeFor(sql, P, P, other), P, other);
        assertEquals(Decision.DENY, r.decision());
        assertEquals(2, r.evidence().parentCanonicalSha256().size());
        assertEquals(java.util.List.of(Violation.DATA), r.evidence().violations());
    }

    @Test
    void reapprovalRequiresRecordedApprovalWithinOrganizationalCap() {
        Authority child = P.toBuilder().paymentCap(new BigDecimal("250.00")).build();
        Verifier v = verifier();
        var pending = v.verifyCanonical(child, false, P);
        assertEquals(Decision.REAPPROVAL, pending.decision());
        assertEquals(java.util.List.of(Violation.PAYMENT_AMOUNT), pending.evidence().violations());

        ReapprovalGrant grant = new ReapprovalGrant("g-1", "alice@example.com", "finance-approver",
                new BigDecimal("250.00"), Instant.parse("2026-12-08T00:00:00Z"));
        var approved = v.reapprove(pending, grant, false, P);
        assertEquals(Decision.PERMIT, approved.decision());
        assertNotNull(approved.evidence().reapproval());
        assertEquals("alice@example.com", approved.evidence().reapproval().approverSubject());
        assertTrue(approved.evidence().canonicalJson().contains("\"approverRole\":\"finance-approver\""));

        ReapprovalGrant tooSmall = new ReapprovalGrant("g-2", "alice@example.com", "finance-approver",
                new BigDecimal("200.00"), Instant.parse("2026-12-08T00:00:00Z"));
        assertEquals(Decision.DENY, v.reapprove(pending, tooSmall, false, P).decision());
        ReapprovalGrant expired = new ReapprovalGrant("g-3", "alice@example.com", "finance-approver",
                new BigDecimal("250.00"), Instant.parse("2026-12-01T00:00:00Z"));
        assertEquals(Decision.DENY, v.reapprove(pending, expired, false, P).decision());
        ReapprovalGrant aboveOrg = new ReapprovalGrant("g-4", "alice@example.com", "finance-approver",
                new BigDecimal("900.00"), Instant.parse("2026-12-08T00:00:00Z"));
        assertEquals(Decision.DENY, v.reapprove(pending, aboveOrg, false, P).decision());
        assertThrows(IllegalArgumentException.class, () -> new ReapprovalGrant("g-5", " ", "role",
                BigDecimal.ONE, Instant.parse("2026-12-08T00:00:00Z")));
    }

    @Test
    void paymentIncreaseWithAnyOtherBroadeningIsDenied() {
        Authority withRecipient = P.toBuilder().paymentCap(new BigDecimal("250.00"))
                .paymentRecipients(Set.of("payee-a", "payee-x")).build();
        assertEquals(Decision.DENY, verifier().verifyCanonical(withRecipient, false, P).decision());
        Authority aboveOrg = P.toBuilder().paymentCap(new BigDecimal("501.00")).build();
        assertEquals(Decision.DENY, verifier().verifyCanonical(aboveOrg, false, P).decision());
        assertThrows(IllegalStateException.class, () -> verifier().reapprove(
                verifier().verifyCanonical(aboveOrg, false, P),
                new ReapprovalGrant("g", "a", "r", BigDecimal.TEN, Instant.parse("2026-12-08T00:00:00Z")), false, P));
    }

    @Test
    void adapterRuntimeFailureFailsClosed() {
        AuthorityAdapter broken = new AuthorityAdapter() {
            @Override public String name() { return "broken"; }
            @Override public String grammarVersion() { return "0"; }
            @Override public Authority normalize(String wire, sadsk.model.ConstraintEnvelope envelope) { throw new IllegalStateException("boom"); }
        };
        assertEquals(Decision.INDETERMINATE, verifier(broken).verify("anything", P).decision());
    }
}

