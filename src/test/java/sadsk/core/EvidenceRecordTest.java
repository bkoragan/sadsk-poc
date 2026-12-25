package sadsk.core;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.math.BigDecimal;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

import org.junit.jupiter.api.Test;

import sadsk.canonical.Authority;
import sadsk.experiment.Fixtures;
import sadsk.model.Action;
import sadsk.model.DataPermission;
import sadsk.wire.SqlAdapter;

/** Evidence determinism (set-order and decimal-scale independence) and Ed25519 authenticity. */
class EvidenceRecordTest {
    @Test
    void fingerprintIsIndependentOfSetOrderAndDecimalScale() {
        Authority p = Fixtures.parent();
        List<DataPermission> perms = List.copyOf(p.dataPermissions());
        Set<DataPermission> reversed = new LinkedHashSet<>();
        for (int i = perms.size() - 1; i >= 0; i--) reversed.add(perms.get(i));
        Authority q = p.toBuilder().dataPermissions(reversed).paymentCap(new BigDecimal("100")).build();
        assertEquals(EvidenceRecord.sha256(p), EvidenceRecord.sha256(q));
        Authority r = p.toBuilder().dataPermissions(Set.of(new DataPermission("tenant-a", "segment-a", "customers", "ssn", Action.READ))).build();
        assertNotEquals(EvidenceRecord.sha256(p), EvidenceRecord.sha256(r));
    }

    @Test
    void canonicalJsonEscapesAndSortsKeys() {
        assertEquals("{\"a\":\"x\\\"y\",\"b\":[1,2]}", CanonicalJson.write(java.util.Map.of("b", List.of(1, 2), "a", "x\"y")));
    }

    @Test
    void evidenceIsSignedAndTamperEvident() throws Exception {
        Verifier v = new Verifier(new SqlAdapter(Fixtures.SCHEMA, Fixtures.UNIQUE_KEYS), Fixtures.ORG_PAYMENT_CAP,
                Fixtures.POLICY_VERSION, Fixtures.CLOCK, Fixtures.ENVELOPE_KEYS.getPublic());
        String sql = "SELECT name FROM customers WHERE tenant_id='tenant-a' AND segment='segment-a' LIMIT 5";
        var result = v.verifyWithEnvelope(sql, Fixtures.envelopeFor(sql, Fixtures.parent()), Fixtures.parent());
        assertEquals(sadsk.model.Decision.PERMIT, result.decision());
        KeyPair kp = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
        String sig = result.evidence().sign(kp.getPrivate());
        assertTrue(result.evidence().verifySignature(kp.getPublic(), sig));
        EvidenceRecord e = result.evidence();
        EvidenceRecord tampered = new EvidenceRecord(e.decisionId(), e.decidedAt(), e.adapterName(), e.adapterGrammarVersion(),
                e.policyVersion(), e.artifactSha256(), sadsk.model.Decision.DENY, e.violations(), e.parentCanonicalSha256(),
                e.childCanonicalSha256(), e.envelopeSha256(), e.reapproval());
        assertFalse(tampered.verifySignature(kp.getPublic(), sig));
        assertEquals(Fixtures.NOW, e.decidedAt());
        assertEquals("3.0.0", e.adapterGrammarVersion());
        assertEquals(SignedEnvelope.sha256(sql), e.artifactSha256());
        assertEquals(Fixtures.POLICY_VERSION, e.policyVersion());
    }
}

