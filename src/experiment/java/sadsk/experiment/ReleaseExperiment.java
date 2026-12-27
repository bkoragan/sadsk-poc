package sadsk.experiment;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;

import sadsk.canonical.Authority;
import sadsk.core.SignedEnvelope;
import sadsk.core.Verifier;
import sadsk.experiment.ChainExperiment.Chain;
import sadsk.experiment.ChainExperiment.Eff;
import sadsk.experiment.ChainExperiment.Hop;
import sadsk.experiment.ChainExperiment.Lang;
import sadsk.experiment.ParentListExperiment.Case;
import sadsk.model.ConstraintEnvelope;
import sadsk.model.Decision;
import sadsk.wire.SqlAdapter;

/**
 * Rows that the database actually releases. The other studies compare what an artifact confers and
 * count an unstated dimension as unlimited, which is also the verifier's rule. Here nothing depends
 * on that rule: a statement runs in H2, and the rows it returns are compared with the numbers and
 * the data scope stated by the grants it derives from.
 *
 * <p>Part 1 executes the final statements of the chain study that the inheriting verifier wrongly
 * permitted. Part 2 takes the chains of the parent-list study whose final statement reads, removes
 * its LIMIT, and leaves the row bound out of its envelope, so that nobody states a bound for the
 * last step. Three designs then fill the gap:</p>
 * <ul>
 *   <li>INFER: the verifier takes the bound of the parents it is shown; nothing passes it on;</li>
 *   <li>FORWARD: the same, and the enforcement point stops at that bound;</li>
 *   <li>SADSK: the same as FORWARD, but only against the parents that the signed envelope names.</li>
 * </ul>
 * A fourth, STATED, is SADSK without computed bounds.
 */
public final class ReleaseExperiment {
    static final int ROWS_PER_SCOPE = 200;
    static final String[] DESIGNS = {"INFER", "FORWARD", "SADSK", "STATED"};

    static final Verifier SQL_ENVELOPE_ROWS = new Verifier(new SqlAdapter(Fixtures.SCHEMA, Fixtures.UNIQUE_KEYS, true), Fixtures.ORG_PAYMENT_CAP,
            Fixtures.POLICY_VERSION, Fixtures.CLOCK, ChainExperiment.KEYS.getPublic());

    /** Same envelope with another row bound and, if names is not null, other parent names. */
    static SignedEnvelope with(SignedEnvelope e, String wire, Integer rows, Set<String> names) {
        ConstraintEnvelope x = e.envelope();
        return SignedEnvelope.sign(new ConstraintEnvelope(SignedEnvelope.sha256(wire), names == null ? x.parentsSha256() : names, rows, x.paymentCap(),
                x.paymentRecipients(), x.objects(), x.agents(), x.audiences(), x.remainingDepth(), x.validFrom(), x.validUntil(), x.purpose()),
                ChainExperiment.KEYS.getPrivate());
    }

    /** The row bound to apply to the final statement, or -1 if the chain is refused. */
    static int decide(Case k, String sql, String design) {
        Chain c = k.chain;
        boolean named = design.equals("SADSK") || design.equals("STATED");
        for (int i = 0; i < c.hops.size(); i++) {
            Hop h = c.hops.get(i);
            List<Authority> shown = new ArrayList<>();
            if (i == k.at && !k.shown.isEmpty()) shown.addAll(k.shown);
            else for (int p : h.parents) shown.add(ParentListExperiment.authority(c, p));
            Set<String> names = named ? null : Fixtures.hashes(shown.toArray(new Authority[0]));
            boolean last = h.lang == Lang.SQL;
            int bound = shown.stream().mapToInt(Authority::maxRows).min().orElseThrow();
            String wire = last ? sql : h.wire;
            SignedEnvelope e = with(h.envelope, wire, last ? design.equals("STATED") ? null : (Integer) bound : h.envelope.envelope().maxRows(), names);
            Verifier v = last ? SQL_ENVELOPE_ROWS : ChainExperiment.VERIFIERS.get(h.lang);
            if (v.verifyWithEnvelope(wire, e, shown.get(0), shown.subList(1, shown.size()).toArray(new Authority[0])).decision() != Decision.PERMIT) return -1;
            if (last) return design.equals("INFER") ? 0 : bound;
        }
        throw new IllegalStateException();
    }

    static Set<String> cells(GroundTruthOracle.Effect x) {
        Set<String> s = new HashSet<>();
        for (var c : x.cells()) ChainExperiment.addCells(s, c.tenant(), c.segment(), c.column(), c.action().name().toLowerCase(java.util.Locale.ROOT));
        return s;
    }

    /** All true ancestors of the last hop: roots as negative numbers, hops as indices. */
    static void ancestors(Chain c, int hop, Set<Integer> out) {
        for (int p : c.hops.get(hop).parents) if (out.add(p) && p >= 0) ancestors(c, p, out);
    }

    public static void main(String[] args) throws Exception {
        Path out = Path.of(args[0]);
        StringBuilder text = new StringBuilder("Rows released by the database, compared with what the grants state\n");

        Map<String, Set<String>> engine = ChainExperiment.readEngine(out);
        try (GroundTruthOracle db = new GroundTruthOracle("release1", ChainExperiment.ROWS_PER_SCOPE)) {
            int unsafe = 0, beyond = 0, noLimit = 0;
            for (Chain c : ChainExperiment.generate()) {
                if (ChainExperiment.decide(c, "INHERIT").decision() != Decision.PERMIT) continue;
                List<Eff> effs = new ArrayList<>();
                boolean contained = true;
                for (Hop h : c.hops) {
                    Eff e = ChainExperiment.eff(h, engine, db);
                    effs.add(e);
                    for (int p : h.parents) contained &= e.within(p < 0 ? ChainExperiment.eff(c.roots.get(-p - 1)) : effs.get(p), h.lang != Lang.SQL);
                }
                if (contained) continue;
                unsafe++;
                Eff last = effs.get(effs.size() - 1);
                if (last.rows == Long.MAX_VALUE) noLimit++;
                Set<Integer> roots = new TreeSet<>();
                ChainExperiment.rootsOf(c, c.hops.size() - 1, roots);
                boolean over = false;
                for (int r : roots) {
                    Eff g = ChainExperiment.eff(c.roots.get(r));
                    over |= last.rows > g.rows || !g.data.containsAll(last.data);
                }
                if (over) beyond++;
            }
            text.append("\nPart 1. Chain study, permitted by the inheriting verifier although uncontained: ").append(unsafe)
                    .append("\n  final statement released rows or cells beyond a root: ").append(beyond).append('\n');
        }

        Map<String, Set<String>> engine2 = ChainExperiment.readEngine(out.resolve("parent_list"));
        StringBuilder csv = new StringBuilder("seed,index,parent_list,rows_allowed");
        for (String d : DESIGNS) csv.append(',').append(d).append("_permitted,").append(d).append("_rows,").append(d).append("_beyond");
        csv.append('\n');
        // per kind and design: chains, permitted, beyond, excess rows
        Map<String, Map<String, long[]>> t = new LinkedHashMap<>();
        for (String kind : ParentListExperiment.KINDS) {
            Map<String, long[]> m = new LinkedHashMap<>();
            for (String d : DESIGNS) m.put(d, new long[4]);
            t.put(kind, m);
        }
        int skipped = 0;
        try (GroundTruthOracle db = new GroundTruthOracle("release2", ROWS_PER_SCOPE)) {
            for (Case k : ParentListExperiment.generate()) {
                Chain c = k.chain;
                Hop last = c.hops.get(c.hops.size() - 1);
                if (!last.wire.startsWith("SELECT")) { skipped++; continue; }
                String sql = last.wire.replaceFirst(" LIMIT \\d+$", "");
                if (sql.equals(last.wire)) throw new IllegalStateException(last.wire);
                Set<Integer> anc = new TreeSet<>();
                ancestors(c, c.hops.size() - 1, anc);
                long allowed = Long.MAX_VALUE;
                List<Set<String>> scopes = new ArrayList<>();
                for (int p : anc) {
                    Eff g = p < 0 ? ChainExperiment.eff(c.roots.get(-p - 1)) : ChainExperiment.eff(c.hops.get(p), engine2, db);
                    allowed = Math.min(allowed, g.rows);
                    scopes.add(g.data);
                }
                csv.append(c.seed).append(',').append(c.index).append(',').append(k.kind).append(',').append(allowed);
                for (String d : DESIGNS) {
                    int bound = decide(k, sql, d);
                    long[] n = t.get(k.kind).get(d);
                    n[0]++;
                    if (bound < 0) { csv.append(",false,0,false"); continue; }
                    n[1]++;
                    GroundTruthOracle.Effect x = db.observe(sql, bound);
                    if (!x.executed()) throw new IllegalStateException(x.error());
                    Set<String> got = cells(x);
                    boolean beyond = x.rows() > allowed || scopes.stream().anyMatch(s -> !s.containsAll(got));
                    if (beyond) n[2]++;
                    n[3] += Math.max(0, x.rows() - allowed);
                    csv.append(",true,").append(x.rows()).append(',').append(beyond);
                }
                csv.append('\n');
            }
        }
        Files.writeString(out.resolve("release_results.csv"), csv.toString());
        text.append("\nPart 2. Final SELECT without LIMIT and without a stated row bound; ").append(ROWS_PER_SCOPE).append(" rows per tenant and segment\n")
                .append("  (").append(skipped).append(" of 5000 chains end in an UPDATE and are left out)\n\n| Parent list | design | chains | completed | released beyond a true grant | excess rows |\n|---|---|---|---|---|---|\n");
        t.forEach((kind, m) -> m.forEach((d, n) -> text.append("| ").append(kind).append(" | ").append(d).append(" | ").append(n[0]).append(" | ").append(n[1])
                .append(" | ").append(n[2]).append(" | ").append(n[3]).append(" |\n")));
        Files.writeString(out.resolve("release_summary.txt"), text.toString());
        System.out.println(text);
    }
}
