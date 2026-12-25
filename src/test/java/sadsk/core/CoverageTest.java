package sadsk.core;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.math.BigDecimal;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.EnumSet;
import java.util.List;
import java.util.Random;
import java.util.Set;

import org.junit.jupiter.api.Test;

import sadsk.canonical.Authority;
import sadsk.canonical.Violation;
import sadsk.experiment.Fixtures;
import sadsk.model.Action;
import sadsk.model.ConstraintEnvelope;
import sadsk.model.DataPermission;
import sadsk.model.Decision;
import sadsk.wire.AuthorityAdapter;
import sadsk.wire.SqlAdapter;

/** The coverage theorem, checked on random records against the containment check of the verifier. */
class CoverageTest {
    static final Set<String> ANY = Set.of("*");
    static final Verifier V = new Verifier(new SqlAdapter(Fixtures.SCHEMA, Fixtures.UNIQUE_KEYS), BigDecimal.ZERO, "test", Fixtures.CLOCK);

    static <T> T pick(Random r, List<T> of) { return of.get(r.nextInt(of.size())); }

    static Set<String> set(Random r, boolean stated) {
        return pick(r, stated ? List.of(ANY, ANY, Set.of("a"), Set.of("b"), Set.of("a", "b")) : List.of(ANY, Set.of("a"), Set.of("a", "b"), Set.of("b", "c")));
    }

    static Instant day(int d) { return Fixtures.NOW.plus(d, ChronoUnit.DAYS); }

    static Authority random(Random r, boolean stated) {
        List<DataPermission> d = new ArrayList<>();
        for (int i = 0; i <= r.nextInt(3); i++) {
            d.add(new DataPermission(pick(r, List.of("*", "t")), pick(r, List.of("*", "g")), "customers", pick(r, List.of("*", "id")), Action.READ));
        }
        return new Authority(Set.copyOf(d), pick(r, List.of(1, 5, 20, Authority.UNBOUNDED_ROWS)),
                pick(r, List.of(BigDecimal.ZERO, BigDecimal.TEN, Authority.UNBOUNDED_PAYMENT)), set(r, stated), set(r, stated), set(r, stated), set(r, stated),
                pick(r, stated ? List.of(0, 1, Authority.UNBOUNDED_DEPTH) : List.of(0, 1, 2, 3, Authority.UNBOUNDED_DEPTH)),
                pick(r, List.of(Instant.MIN, day(-2), day(-1))), pick(r, List.of(day(1), day(2), Instant.MAX)), pick(r, List.of("*", "*", "p", "q")));
    }

    /** A random envelope; most fields silent. Bounds that allow nobody and nothing are not generated. */
    static ConstraintEnvelope envelope(Random r) {
        List<Set<String>> sets = List.of(Set.of("a"), Set.of("b"), Set.of("a", "b"), Set.of("b", "c"));
        return new ConstraintEnvelope("", null, r.nextBoolean() ? null : pick(r, List.of(1, 3, 5, 20)),
                r.nextBoolean() ? null : pick(r, List.of(BigDecimal.ZERO, BigDecimal.ONE, BigDecimal.TEN)),
                r.nextBoolean() ? null : pick(r, sets), r.nextBoolean() ? null : pick(r, sets), r.nextBoolean() ? null : pick(r, sets), r.nextBoolean() ? null : pick(r, sets),
                r.nextBoolean() ? null : r.nextInt(3), r.nextBoolean() ? null : day(-r.nextInt(3)), r.nextBoolean() ? null : day(1 + r.nextInt(2)),
                r.nextBoolean() ? null : pick(r, List.of("p", "q")));
    }

    static boolean contained(Authority child, boolean hop, List<Authority> parents) {
        return parents.stream().allMatch(p -> V.violatedDimensions(child, p, hop).isEmpty());
    }

    /** a has no more authority than b in any dimension that an envelope can bound. */
    static boolean below(Authority a, Authority b) { return V.violatedDimensions(a, b, false).isEmpty(); }

    static boolean usable(Authority a) { return !a.agents().isEmpty() && !a.audiences().isEmpty(); }

    @Test
    void theEnvelopeSufficesIsWeakestAndIsMissingOnlyIfNoneSuffices() {
        Random r = new Random(20261224);
        int covered = 0;
        int uncovered = 0;
        int sufficient = 0;
        for (int i = 0; i < 100_000; i++) {
            Authority s = random(r, true);
            List<Authority> parents = new ArrayList<>();
            for (int k = 0; k <= r.nextInt(3); k++) parents.add(random(r, false));
            boolean hop = r.nextBoolean();
            Set<Violation> can = EnumSet.noneOf(Violation.class);
            for (Violation v : Violation.values()) if (r.nextInt(6) > 0) can.add(v);
            Coverage.Result c = Coverage.weakest("x", s, hop, parents, can);
            Authority best = c.envelope() == null ? null : Coverage.enforce(s, c.envelope(), can);
            if (best != null) {
                covered++;
                assertTrue(contained(best, hop, parents), () -> s + " " + parents);
            } else uncovered++;
            for (int k = 0; k < 40; k++) {
                Authority other = Coverage.enforce(s, k == 0 ? ConstraintEnvelope.none("") : envelope(r), can);
                if (!usable(other) || !contained(other, hop, parents)) continue;
                sufficient++;
                assertTrue(best != null, "an envelope suffices although none was found");
                assertTrue(below(other, best), "a sufficient envelope allows more");
            }
        }
        System.out.println("Coverage: covered " + covered + ", uncovered " + uncovered + ", other sufficient envelopes compared " + sufficient);
        assertTrue(covered > 1000 && uncovered > 1000 && sufficient > 1000);
    }

    static final Authority P = Fixtures.parent();
    static final String SQL = "SELECT name FROM customers WHERE tenant_id = 'tenant-a' AND segment = 'segment-a'";

    static Verifier sql(Set<Violation> can) {
        return new Verifier(new SqlAdapter(Fixtures.SCHEMA, Fixtures.UNIQUE_KEYS), BigDecimal.ZERO, "test", Fixtures.CLOCK, Fixtures.ENVELOPE_KEYS.getPublic(), can);
    }

    static Coverage.Result weakest(Set<Violation> can) throws Exception {
        AuthorityAdapter a = new SqlAdapter(Fixtures.SCHEMA, Fixtures.UNIQUE_KEYS);
        return Coverage.weakest(SQL, a.normalize(SQL, ConstraintEnvelope.none("")), false, List.of(P), can);
    }

    @Test
    void aStatementWithoutLimitIsPermittedWithTheComputedBounds() throws Exception {
        Set<Violation> can = EnumSet.complementOf(EnumSet.of(Violation.DATA));
        Coverage.Result c = weakest(can);
        assertEquals(EnumSet.of(Violation.MAX_ROWS, Violation.AGENTS, Violation.AUDIENCE, Violation.VALIDITY, Violation.PURPOSE), c.gap());
        assertEquals(P.maxRows(), c.envelope().maxRows());
        assertEquals(Decision.PERMIT, sql(can).verifyWithEnvelope(SQL, SignedEnvelope.sign(c.envelope(), Fixtures.ENVELOPE_KEYS.getPrivate()), P).decision());
    }

    @Test
    void aBoundThatNobodyEnforcesDoesNotCount() throws Exception {
        Set<Violation> can = EnumSet.of(Violation.MAX_ROWS, Violation.AGENTS, Violation.AUDIENCE, Violation.VALIDITY);
        assertEquals(EnumSet.of(Violation.PURPOSE), weakest(can).uncovered());
        SignedEnvelope all = Fixtures.envelopeFor(SQL, P);
        assertEquals(Decision.DENY, sql(can).verifyWithEnvelope(SQL, all, P).decision());
    }
}
