package sadsk.experiment;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.EnumSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;

import sadsk.canonical.Authority;
import sadsk.canonical.Violation;
import sadsk.core.ChainVerifier;
import sadsk.core.Coverage;
import sadsk.core.SignedEnvelope;
import sadsk.core.Verifier;
import sadsk.experiment.ChainExperiment.Chain;
import sadsk.experiment.ChainExperiment.Eff;
import sadsk.experiment.ChainExperiment.Hop;
import sadsk.experiment.ChainExperiment.Lang;
import sadsk.experiment.ChainExperiment.Spec;
import sadsk.model.ConstraintEnvelope;
import sadsk.model.Decision;
import sadsk.wire.UnsupportedWireFormatException;

/**
 * The artifacts of the chain study without their envelopes. For every hop the verifier computes the
 * weakest sufficient envelope, or refuses. The ground truth of {@link ChainExperiment} is applied to
 * the artifact together with that envelope; a statement runs with the row bound enforced.
 */
public final class CoverageExperiment {
    public static void main(String[] args) throws Exception {
        Path out = Path.of(args[0]);
        Map<String, Set<String>> engine = ChainExperiment.readEngine(out);
        StringBuilder text = new StringBuilder("Chain study with computed envelopes (5,000 chains, no handwritten bounds)\n");
        for (boolean purpose : new boolean[]{true, false}) {
            Set<Violation> carried = EnumSet.complementOf(EnumSet.of(Violation.DATA));
            Set<Violation> atStatement = purpose ? carried : EnumSet.of(Violation.MAX_ROWS, Violation.AGENTS, Violation.AUDIENCE, Violation.VALIDITY);
            int permitted = 0;
            int unsafe = 0;
            int dataOk = 0;
            Map<String, Integer> refused = new TreeMap<>();
            try (GroundTruthOracle db = new GroundTruthOracle("coverage_" + purpose, ChainExperiment.ROWS_PER_SCOPE)) {
                for (Chain c : ChainExperiment.generate()) {
                    List<Authority> done = new ArrayList<>();
                    List<Eff> effs = new ArrayList<>();
                    List<Authority> roots = c.roots.stream().map(Spec::authority).toList();
                    ChainVerifier chain = new ChainVerifier(roots);
                    String why = null;
                    boolean contained = true;
                    // Whether the data stays within every parent, judged by the oracle.
                    boolean closable = true;
                    List<Eff> bare = new ArrayList<>();
                    for (Hop h : c.hops) {
                        SignedEnvelope issued = h.envelope;
                        boolean genuine = h.envelopeGenuine;
                        h.envelopeGenuine = false;
                        Eff e = ChainExperiment.eff(h, engine, db);
                        bare.add(e);
                        for (int p : h.parents) closable &= (p < 0 ? ChainExperiment.eff(c.roots.get(-p - 1)) : bare.get(p)).data.containsAll(e.data);
                        h.envelope = issued;
                        h.envelopeGenuine = genuine;
                    }
                    if (closable) dataOk++;
                    for (Hop h : c.hops) {
                        List<Authority> parents = h.parents.stream().map(p -> p < 0 ? roots.get(-p - 1) : done.get(p)).toList();
                        Set<Violation> can = h.lang == Lang.SQL ? atStatement : carried;
                        Coverage.Result r;
                        try {
                            var a = ChainExperiment.adapter(h.lang);
                            r = Coverage.weakest(h.wire, a.normalize(h.wire, ConstraintEnvelope.none("")), a.delegationHop(), parents, can);
                        } catch (UnsupportedWireFormatException e) {
                            why = "outside the grammar";
                            break;
                        }
                        if (r.envelope() == null) { why = "not coverable: " + r.uncovered(); break; }
                        SignedEnvelope signed = SignedEnvelope.sign(r.envelope(), ChainExperiment.KEYS.getPrivate());
                        Verifier v = new Verifier(ChainExperiment.adapter(h.lang), Fixtures.ORG_PAYMENT_CAP, Fixtures.POLICY_VERSION, Fixtures.CLOCK, ChainExperiment.KEYS.getPublic(), can);
                        Verifier.VerificationResult d = chain.verify(v, h.wire, signed);
                        if (d.decision() != Decision.PERMIT) { why = "verifier: " + d.decision() + " " + d.evidence().violations(); break; }
                        done.add(d.normalizedChild());
                        // What remains once the enforcement point applies the envelope, on sets and intervals.
                        Eff e = bare.get(effs.size());
                        apply(e, r.envelope());
                        effs.add(e);
                        for (int p : h.parents) contained &= e.within(p < 0 ? ChainExperiment.eff(c.roots.get(-p - 1)) : effs.get(p), h.lang != Lang.SQL);
                    }
                    if (why == null) { permitted++; if (!contained) unsafe++; } else refused.merge((closable ? "data within every parent, " : "data beyond a parent, ") + why, 1, Integer::sum);
                }
            }
            text.append("\nEnforcement point ").append(purpose ? "can bound every dimension except data" : "cannot bind a purpose at the statement").append("\n  permitted ").append(permitted)
                    .append(", of these beyond a parent ").append(unsafe).append(", refused ").append(5000 - permitted).append("; chains whose data stays within every parent ").append(dataOk).append('\n');
            refused.forEach((k, v) -> text.append("  refused, ").append(k).append(": ").append(v).append('\n'));
        }
        Files.writeString(out.resolve("coverage_summary.txt"), text.toString());
        System.out.println(text);
    }

    private static void apply(Eff e, ConstraintEnvelope b) {
        if (b.maxRows() != null) e.rows = Math.min(e.rows, b.maxRows());
        if (b.paymentCap() != null) e.pay = Math.min(e.pay, b.paymentCap().longValueExact());
        if (b.paymentRecipients() != null) e.payees = common(e.payees, b.paymentRecipients());
        if (b.objects() != null) e.objects = common(e.objects, b.objects());
        if (b.agents() != null) e.agents = common(e.agents, b.agents());
        if (b.audiences() != null) e.audiences = common(e.audiences, b.audiences());
        if (b.remainingDepth() != null) e.depth = Math.min(e.depth, b.remainingDepth());
        if (b.validFrom() != null && b.validFrom().isAfter(e.from)) e.from = b.validFrom();
        if (b.validUntil() != null && b.validUntil().isBefore(e.until)) e.until = b.validUntil();
        if (b.purpose() != null) e.purposes = common(e.purposes, Set.of(b.purpose()));
    }

    private static Set<String> common(Set<String> a, Set<String> b) {
        Set<String> s = new java.util.HashSet<>(a);
        s.retainAll(b);
        return s;
    }
}
