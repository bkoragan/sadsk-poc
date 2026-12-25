package sadsk.core;

import java.math.BigDecimal;
import java.time.Instant;
import java.util.EnumSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

import sadsk.canonical.Authority;
import sadsk.canonical.Violation;
import sadsk.model.ConstraintEnvelope;
import sadsk.model.DataPermission;

/**
 * Coverage: can an enforcement point close the gap between an artifact and its parents, and with
 * which bounds? The ten dimensions are named by {@link Violation}.
 *
 * <p>Let s be the record of the artifact alone and m the meet of its parents. The gap is the set of
 * dimensions in which s exceeds m. If the enforcement point can apply bounds in all of them, the
 * envelope that states m there, and nothing elsewhere, is the weakest sufficient one. If it cannot
 * apply a bound in one of them, no envelope makes the artifact safe.</p>
 */
public final class Coverage {
    private Coverage() {}

    /**
     * @param gap       dimensions in which the artifact alone exceeds a parent
     * @param uncovered gap dimensions that the enforcement point cannot bound, or whose bound would allow nothing
     * @param envelope  the weakest sufficient envelope; null if something is uncovered
     */
    public record Result(Set<Violation> gap, Set<Violation> uncovered, ConstraintEnvelope envelope) {}

    public static Result weakest(String wire, Authority stated, boolean delegationHop, List<Authority> parents, Set<Violation> enforceable) {
        Authority m = meet(parents);
        // A delegating hop must end strictly below its parents.
        int depth = delegationHop ? m.remainingDepth() - 1 : m.remainingDepth();
        Set<Violation> gap = EnumSet.noneOf(Violation.class);
        Set<Violation> uncovered = EnumSet.noneOf(Violation.class);
        if (!dataWithin(stated.dataPermissions(), m.dataPermissions())) gap.add(Violation.DATA);
        if (stated.maxRows() > m.maxRows()) gap.add(Violation.MAX_ROWS);
        if (stated.paymentCap().compareTo(m.paymentCap()) > 0) gap.add(Violation.PAYMENT_AMOUNT);
        if (!within(stated.paymentRecipients(), m.paymentRecipients())) gap.add(Violation.PAYMENT_RECIPIENTS);
        if (!within(stated.objects(), m.objects())) gap.add(Violation.OBJECTS);
        if (!within(stated.agents(), m.agents())) {
            gap.add(Violation.AGENTS);
            if (meet(stated.agents(), m.agents()).isEmpty()) uncovered.add(Violation.AGENTS);
        }
        if (!within(stated.audiences(), m.audiences())) {
            gap.add(Violation.AUDIENCE);
            if (meet(stated.audiences(), m.audiences()).isEmpty()) uncovered.add(Violation.AUDIENCE);
        }
        if (stated.remainingDepth() > depth) {
            gap.add(Violation.DEPTH);
            if (depth < 0) uncovered.add(Violation.DEPTH);
        }
        if (stated.validFrom().isBefore(m.validFrom()) || stated.validUntil().isAfter(m.validUntil())) {
            gap.add(Violation.VALIDITY);
            if (!later(stated.validFrom(), m.validFrom()).isBefore(earlier(stated.validUntil(), m.validUntil()))) uncovered.add(Violation.VALIDITY);
        }
        if (!covers(m.purpose(), stated.purpose())) {
            gap.add(Violation.PURPOSE);
            if (m.purpose().equals(NO_PURPOSE) || !stated.purpose().equals(Authority.ANY)) uncovered.add(Violation.PURPOSE);
        }
        for (Violation d : gap) if (d == Violation.DATA || !enforceable.contains(d)) uncovered.add(d);
        if (!uncovered.isEmpty()) return new Result(gap, uncovered, null);
        Set<String> names = new LinkedHashSet<>();
        for (Authority p : parents) names.add(EvidenceRecord.sha256(p));
        boolean time = gap.contains(Violation.VALIDITY);
        return new Result(gap, uncovered, new ConstraintEnvelope(SignedEnvelope.sha256(wire), names,
                gap.contains(Violation.MAX_ROWS) ? m.maxRows() : null,
                gap.contains(Violation.PAYMENT_AMOUNT) ? m.paymentCap() : null,
                gap.contains(Violation.PAYMENT_RECIPIENTS) ? m.paymentRecipients() : null,
                gap.contains(Violation.OBJECTS) ? m.objects() : null,
                gap.contains(Violation.AGENTS) ? m.agents() : null,
                gap.contains(Violation.AUDIENCE) ? m.audiences() : null,
                gap.contains(Violation.DEPTH) ? depth : null,
                time ? m.validFrom() : null, time ? m.validUntil() : null,
                gap.contains(Violation.PURPOSE) ? m.purpose() : null));
    }

    /** The authority left when the enforcement point applies those bounds of e that it can enforce. */
    public static Authority enforce(Authority stated, ConstraintEnvelope e, Set<Violation> enforceable) {
        Authority.Builder b = stated.toBuilder();
        if (e.maxRows() != null && enforceable.contains(Violation.MAX_ROWS)) b.maxRows(Math.min(stated.maxRows(), e.maxRows()));
        if (e.paymentCap() != null && enforceable.contains(Violation.PAYMENT_AMOUNT)) b.paymentCap(stated.paymentCap().min(e.paymentCap()));
        if (e.paymentRecipients() != null && enforceable.contains(Violation.PAYMENT_RECIPIENTS)) b.paymentRecipients(meet(stated.paymentRecipients(), e.paymentRecipients()));
        if (e.objects() != null && enforceable.contains(Violation.OBJECTS)) b.objects(meet(stated.objects(), e.objects()));
        if (e.agents() != null && enforceable.contains(Violation.AGENTS)) b.agents(meet(stated.agents(), e.agents()));
        if (e.audiences() != null && enforceable.contains(Violation.AUDIENCE)) b.audiences(meet(stated.audiences(), e.audiences()));
        if (e.remainingDepth() != null && enforceable.contains(Violation.DEPTH)) b.remainingDepth(Math.min(stated.remainingDepth(), e.remainingDepth()));
        if (enforceable.contains(Violation.VALIDITY)) {
            if (e.validFrom() != null) b.validFrom(later(stated.validFrom(), e.validFrom()));
            if (e.validUntil() != null) b.validUntil(earlier(stated.validUntil(), e.validUntil()));
        }
        // Two different labels have no common purpose; the stated one is kept and containment then decides.
        if (e.purpose() != null && enforceable.contains(Violation.PURPOSE) && stated.purpose().equals(Authority.ANY)) b.purpose(e.purpose());
        return b.build();
    }

    /** Greatest lower bound of the parents. */
    private static Authority meet(List<Authority> parents) {
        Authority m = parents.get(0);
        for (Authority p : parents.subList(1, parents.size())) {
            Set<DataPermission> data = new LinkedHashSet<>();
            for (DataPermission a : m.dataPermissions()) for (DataPermission c : p.dataPermissions()) {
                String t = meet(a.tenant(), c.tenant());
                String g = meet(a.segment(), c.segment());
                String col = meet(a.column(), c.column());
                if (t != null && g != null && col != null && a.table().equals(c.table()) && a.action() == c.action()) {
                    data.add(new DataPermission(t, g, a.table(), col, a.action()));
                }
            }
            BigDecimal pay = m.paymentCap().min(p.paymentCap());
            String purpose = meet(m.purpose(), p.purpose());
            if (purpose == null) purpose = NO_PURPOSE;
            m = new Authority(data, Math.min(m.maxRows(), p.maxRows()), pay, meet(m.paymentRecipients(), p.paymentRecipients()),
                    meet(m.objects(), p.objects()), meet(m.agents(), p.agents()), meet(m.audiences(), p.audiences()),
                    Math.min(m.remainingDepth(), p.remainingDepth()), later(m.validFrom(), p.validFrom()), earlier(m.validUntil(), p.validUntil()), purpose);
        }
        return m;
    }

    /** Not a label that a grant can carry; stands for the empty purpose. */
    private static final String NO_PURPOSE = "\u0000none";

    private static String meet(String a, String b) {
        if (a.equals(Authority.ANY)) return b;
        return b.equals(Authority.ANY) || a.equals(b) ? a : null;
    }

    private static Set<String> meet(Set<String> a, Set<String> b) {
        if (a.contains(Authority.ANY)) return b;
        if (b.contains(Authority.ANY)) return a;
        Set<String> s = new LinkedHashSet<>(a);
        s.retainAll(b);
        return s;
    }

    private static boolean within(Set<String> child, Set<String> parent) {
        return parent.contains(Authority.ANY) || parent.containsAll(child);
    }

    private static boolean dataWithin(Set<DataPermission> child, Set<DataPermission> parent) {
        return child.stream().allMatch(c -> parent.stream().anyMatch(p -> covers(p.tenant(), c.tenant()) && covers(p.segment(), c.segment())
                && p.table().equals(c.table()) && covers(p.column(), c.column()) && p.action() == c.action()));
    }

    private static boolean covers(String parent, String child) { return parent.equals(Authority.ANY) || parent.equals(child); }

    private static Instant later(Instant a, Instant b) { return a.isAfter(b) ? a : b; }

    private static Instant earlier(Instant a, Instant b) { return a.isBefore(b) ? a : b; }
}
