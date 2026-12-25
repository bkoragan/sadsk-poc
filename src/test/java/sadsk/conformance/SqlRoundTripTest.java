package sadsk.conformance;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;

import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import sadsk.canonical.Authority;
import sadsk.core.Verifier;
import sadsk.experiment.Fixtures;
import sadsk.experiment.GroundTruthOracle;
import sadsk.model.Decision;
import sadsk.wire.SqlAdapter;

/**
 * Database round trip: every SQL vector accepted by the adapter is executed in H2 and the observed
 * effect must be contained in the normalized child authority (adapter soundness, Definition 1).
 * Every PERMIT must also be contained in the parent according to the independent oracle.
 */
class SqlRoundTripTest {
    static GroundTruthOracle oracle;

    @BeforeAll
    static void setUp() throws Exception {
        oracle = new GroundTruthOracle("roundtrip");
    }

    @AfterAll
    static void tearDown() throws Exception {
        oracle.close();
    }

    @Test
    void acceptedStatementsAreSoundAgainstRealExecution() {
        SqlAdapter adapter = new SqlAdapter(Fixtures.SCHEMA, Fixtures.UNIQUE_KEYS);
        Verifier verifier = new Verifier(adapter, Fixtures.ORG_PAYMENT_CAP, Fixtures.POLICY_VERSION, Fixtures.CLOCK,
                Fixtures.ENVELOPE_KEYS.getPublic());
        List<ConformanceVectorTest.Vector> vectors = ConformanceVectorTest.load("sql");
        int accepted = 0;
        List<String> rejectedByH2 = new java.util.ArrayList<>();
        for (var v : vectors) {
            Verifier.VerificationResult r = verifier.verifyWithEnvelope(v.input(),
                    Fixtures.envelopeFor(v.input(), Fixtures.parent()), Fixtures.parent());
            if (r.decision() == Decision.INDETERMINATE) continue;
            accepted++;
            Authority child = r.normalizedChild();
            GroundTruthOracle.Effect effect = oracle.observe(v.input());
            // A statement H2 rejects (e.g. a type-mismatched literal) has no effect and is trivially contained.
            if (!effect.executed()) { rejectedByH2.add(v.id()); continue; }
            assertTrue(GroundTruthOracle.contained(effect, child), v + " under-normalized: effect " + effect + " not within child");
            if (r.decision() == Decision.PERMIT) {
                assertTrue(GroundTruthOracle.contained(effect, Fixtures.parent()), v + " PERMIT but effect exceeds parent");
            }
        }
        // Reported so that the paper can state how many accepted vectors were not actually exercised.
        System.out.println("SQL round trip: accepted=" + accepted + ", rejected by H2=" + rejectedByH2);
        assertTrue(accepted >= 15, "expected a meaningful number of accepted statements, got " + accepted);
    }

    @Test
    void wireExperimentHasNoFalsePermitsForSadsk() throws Exception {
        var rows = sadsk.experiment.WireExperiment.run();
        long falsePermits = rows.stream().filter(r -> !r.gtContained() && r.decisions().get("SADSK") == Decision.PERMIT).count();
        assertEquals(0, falsePermits);
        long legacyFalsePermits = rows.stream().filter(r -> !r.gtContained() && r.decisions().get("LEGACY_REGEX") == Decision.PERMIT).count();
        assertTrue(legacyFalsePermits > 0, "the legacy regex baseline is expected to under-normalize");
    }
}


