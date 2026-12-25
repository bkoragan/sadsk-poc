package sadsk.core;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.math.BigDecimal;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Random;
import java.util.Set;

import org.junit.jupiter.api.Test;

import sadsk.canonical.Authority;
import sadsk.experiment.Fixtures;
import sadsk.model.Action;
import sadsk.model.DataPermission;
import sadsk.wire.SqlAdapter;

/**
 * Seeded property tests for the algebraic premises of Theorem 1:
 * reflexivity of containment, transitivity across hops (the induction step), and fan-in
 * conjunction (containment in every parent iff no violation against any parent).
 */
class ContainmentPropertyTest {
    static final Verifier V = new Verifier(new SqlAdapter(Fixtures.SCHEMA, Fixtures.UNIQUE_KEYS),
            Fixtures.ORG_PAYMENT_CAP, Fixtures.POLICY_VERSION, Fixtures.CLOCK);
    static final String[] TENANTS = {"tenant-a", "tenant-b", "*"};
    static final String[] SEGMENTS = {"segment-a", "segment-b", "*"};
    static final String[] COLUMNS = {"id", "name", "email", "*"};
    static final String[] PEOPLE = {"a", "b", "c"};

    static <T> Set<T> subset(Random r, List<T> universe) {
        Set<T> s = new LinkedHashSet<>();
        for (T t : universe) if (r.nextBoolean()) s.add(t);
        return s;
    }

    static Authority random(Random r) {
        List<DataPermission> universe = new ArrayList<>();
        for (String t : TENANTS) for (String g : SEGMENTS) for (String c : COLUMNS)
            universe.add(new DataPermission(t, g, "customers", c, r.nextBoolean() ? Action.READ : Action.WRITE));
        Set<DataPermission> data = new LinkedHashSet<>();
        for (int i = 0; i < 1 + r.nextInt(4); i++) data.add(universe.get(r.nextInt(universe.size())));
        long from = Instant.parse("2026-01-01T00:00:00Z").getEpochSecond() + r.nextInt(300) * 86400L;
        long until = from + (1 + r.nextInt(400)) * 86400L;
        return new Authority(data, r.nextInt(200), BigDecimal.valueOf(r.nextInt(600)),
                subset(r, List.of(PEOPLE)), subset(r, List.of(PEOPLE)), subset(r, List.of(PEOPLE)),
                subset(r, List.of(PEOPLE)), r.nextInt(4), Instant.ofEpochSecond(from), Instant.ofEpochSecond(until),
                r.nextInt(5) == 0 ? "other" : "customer-support");
    }

    /** Randomly narrow every dimension, so each generated chain exercises transitivity. */
    static Authority narrow(Random r, Authority a) {
        Set<DataPermission> data = new LinkedHashSet<>();
        for (DataPermission p : a.dataPermissions()) {
            if (!data.isEmpty() && r.nextBoolean()) continue;
            data.add(new DataPermission(pick(r, p.tenant(), "tenant-a"), pick(r, p.segment(), "segment-a"), p.table(),
                    pick(r, p.column(), "name"), p.action()));
        }
        long now = Fixtures.NOW.getEpochSecond();
        long from = a.validFrom().getEpochSecond();
        long until = a.validUntil().getEpochSecond();
        return new Authority(data, r.nextInt(a.maxRows() + 1), BigDecimal.valueOf(r.nextInt(a.paymentCap().intValue() + 1)),
                subset(r, List.copyOf(a.paymentRecipients())), subset(r, List.copyOf(a.objects())),
                subset(r, List.copyOf(a.agents())), subset(r, List.copyOf(a.audiences())),
                r.nextInt(a.remainingDepth() + 1), Instant.ofEpochSecond(from + (long) (r.nextDouble() * (now - from))),
                Instant.ofEpochSecond(until - (long) (r.nextDouble() * (until - now - 1))), a.purpose());
    }

    static String pick(Random r, String value, String specific) {
        return "*".equals(value) && r.nextBoolean() ? specific : value;
    }

    @Test
    void transitivityHoldsOnChainsNarrowedInEveryDimension() {
        Random r = new Random(20261222L);
        int chains = 0;
        while (chains < 10_000) {
            Authority a = random(r);
            if (!V.violatedDimensions(a, a, false).isEmpty()) continue;
            Authority b = narrow(r, a);
            Authority c = narrow(r, b);
            assertTrue(V.violatedDimensions(b, a, false).isEmpty(), "b within a");
            assertTrue(V.violatedDimensions(c, b, false).isEmpty(), "c within b");
            assertTrue(V.violatedDimensions(c, a, false).isEmpty(), "c within a");
            chains++;
        }
    }

    @Test
    void containmentPropertiesHold() {
        Random r = new Random(20261207L);
        int transitivityChecked = 0;
        for (int i = 0; i < 10_000; i++) {
            Authority a = random(r);
            Authority b = random(r);
            Authority c = random(r);
            // Reflexivity whenever the record is currently valid.
            boolean valid = !Fixtures.NOW.isBefore(a.validFrom()) && Fixtures.NOW.isBefore(a.validUntil());
            if (valid) assertTrue(V.violatedDimensions(a, a, false).isEmpty(), "reflexivity");
            // Transitivity: c within b and b within a implies c within a.
            if (V.violatedDimensions(c, b, false).isEmpty() && V.violatedDimensions(b, a, false).isEmpty()) {
                transitivityChecked++;
                assertTrue(V.violatedDimensions(c, a, false).isEmpty(), "transitivity");
            }
            // Fan-in conjunction.
            boolean both = V.violatedDimensions(c, a, false).isEmpty() && V.violatedDimensions(c, b, false).isEmpty();
            assertEquals(both, V.verifyCanonical(c, false, a, b).decision() == sadsk.model.Decision.PERMIT, "fan-in");
        }
        // Make sure the generator produced enough contained chains for transitivity to be exercised.
        Random r2 = new Random(7L);
        for (int i = 0; i < 2_000; i++) {
            Authority a = random(r2);
            if (!V.violatedDimensions(a, a, false).isEmpty()) continue;
            Authority b = a.toBuilder().maxRows(a.maxRows() / 2).build();
            Authority c = b.toBuilder().maxRows(b.maxRows() / 2).paymentCap(BigDecimal.ZERO).build();
            transitivityChecked++;
            assertTrue(V.violatedDimensions(c, a, false).isEmpty(), "constructed chain transitivity");
        }
        assertTrue(transitivityChecked > 100, "transitivity exercised " + transitivityChecked + " times");
    }
}

