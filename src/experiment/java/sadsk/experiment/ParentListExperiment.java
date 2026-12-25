package sadsk.experiment;

import java.nio.file.Files;
import java.nio.file.Path;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Random;
import java.util.Set;

import sadsk.canonical.Authority;
import sadsk.core.CanonicalJson;
import sadsk.core.SignedEnvelope;
import sadsk.core.Verifier;
import sadsk.experiment.ChainExperiment.Chain;
import sadsk.experiment.ChainExperiment.Eff;
import sadsk.experiment.ChainExperiment.Hop;
import sadsk.experiment.ChainExperiment.Lang;
import sadsk.experiment.ChainExperiment.Spec;
import sadsk.model.ConstraintEnvelope;
import sadsk.model.Decision;

/**
 * What happens when an intermediary controls the list of parents shown to the verifier. The issuer
 * signs a genuine envelope that names the true parents. At one hop the artifact is derived from the
 * list the attacker shows instead of the true one:
 * <ul>
 *   <li>omitted: one of two parents is left out;</li>
 *   <li>skipped: the root is shown in place of the previous hop;</li>
 *   <li>widened: a copy of a parent with broader bounds is shown.</li>
 * </ul>
 * One quarter of the chains are controls with the true list. Ground truth compares each artifact with
 * its true parents, using the same method as {@link ChainExperiment}.
 */
public final class ParentListExperiment {
    static final List<String> KINDS = List.of("none", "omitted", "skipped", "widened");

    static final class Case {
        Chain chain = new Chain();
        String kind;
        int at;
        /** Shown instead of the true parents at hop {@link #at}. */
        List<Authority> shown = new ArrayList<>();
    }

    static Spec widen(Spec p, Random r) {
        Spec s = p.copy();
        switch (r.nextInt(5)) {
            case 0 -> s.tenant = "*";
            case 1 -> s.rows += 20 + r.nextInt(100);
            case 2 -> s.pay += 50 + r.nextInt(300);
            case 3 -> s.until = s.until.plus(30 + r.nextInt(300), ChronoUnit.DAYS);
            default -> s.payees.add("payee-x");
        }
        return s;
    }

    static Case make(int seed, int index, Random r) {
        Case k = new Case();
        k.kind = KINDS.get(r.nextInt(KINDS.size()));
        Chain c = k.chain;
        c.seed = seed;
        c.index = index;
        c.roots.add(ChainExperiment.root(r));
        int delegations = k.kind.equals("skipped") ? 2 + r.nextInt(2) : 1 + r.nextInt(3);
        int n = delegations + 1;
        k.at = k.kind.equals("skipped") ? 1 + r.nextInt(n - 1) : r.nextInt(n);
        boolean fanIn = k.kind.equals("omitted") || k.kind.equals("none") && r.nextBoolean();
        Spec prev = c.roots.get(0);
        for (int i = 0; i < n; i++) {
            Hop h = new Hop();
            h.lang = i == delegations ? Lang.SQL : r.nextBoolean() ? Lang.OAUTH : Lang.CEDAR;
            h.parents.add(i == 0 ? -1 : i - 1);
            int after = Math.max(0, delegations - i - 1);
            Spec bound = prev;
            if (i == k.at) {
                Spec second = null;
                if (fanIn) {
                    second = ChainExperiment.secondRoot(prev, r);
                    second.depth = Math.max(second.depth, after + 1);
                    c.roots.add(second);
                    c.fanIn = true;
                    h.parents.add(-2);
                }
                switch (k.kind) {
                    case "omitted" -> {
                        boolean keepFirst = r.nextBoolean();
                        bound = keepFirst ? prev : second;
                        k.shown.add(keepFirst ? authority(c, h.parents.get(0)) : second.authority());
                    }
                    case "skipped" -> { bound = c.roots.get(0); k.shown.add(bound.authority()); }
                    case "widened" -> { bound = widen(prev, r); k.shown.add(bound.authority()); }
                    default -> { if (fanIn) bound = ChainExperiment.meet(prev, second); }
                }
            }
            Spec s = ChainExperiment.narrow(bound, h.lang, after, r);
            boolean actor = h.lang == Lang.OAUTH && s.agents.size() == 1;
            h.wire = switch (h.lang) {
                case OAUTH -> ChainExperiment.oauth(s, actor, r);
                case CEDAR -> ChainExperiment.cedar(s);
                case SQL -> ChainExperiment.sql(s, "", r);
            };
            h.envelope = SignedEnvelope.sign(ChainExperiment.envelope(h.wire, ChainExperiment.parentHashes(c, h), s, h.lang, actor),
                    ChainExperiment.KEYS.getPrivate());
            h.envelopeGenuine = true;
            h.record = ChainExperiment.record(h);
            c.hops.add(h);
            prev = s;
        }
        return k;
    }

    static Authority authority(Chain c, int parent) {
        return parent < 0 ? c.roots.get(-parent - 1).authority() : c.hops.get(parent).record;
    }

    static List<Case> generate() {
        List<Case> out = new ArrayList<>();
        for (int seed = 1; seed <= ChainExperiment.SEEDS; seed++) {
            Random r = new Random(0x9A7E17L * 1_000_003L + seed);
            for (int i = 0; i < ChainExperiment.PER_SEED; i++) out.add(make(seed, i, r));
        }
        return out;
    }

    /** bound = the verifier as it is; otherwise the envelope names whatever list is shown, as if it named none. */
    static Decision decide(Case k, boolean bound) {
        for (int i = 0; i < k.chain.hops.size(); i++) {
            Hop h = k.chain.hops.get(i);
            List<Authority> shown = new ArrayList<>();
            if (i == k.at && !k.shown.isEmpty()) shown.addAll(k.shown);
            else for (int p : h.parents) shown.add(authority(k.chain, p));
            SignedEnvelope e = h.envelope;
            if (!bound) {
                ConstraintEnvelope x = e.envelope();
                e = SignedEnvelope.sign(new ConstraintEnvelope(x.artifactSha256(), Fixtures.hashes(shown.toArray(new Authority[0])),
                        x.maxRows(), x.paymentCap(), x.paymentRecipients(), x.objects(), x.agents(), x.audiences(), x.remainingDepth(),
                        x.validFrom(), x.validUntil(), x.purpose()), ChainExperiment.KEYS.getPrivate());
            }
            Verifier v = ChainExperiment.VERIFIERS.get(h.lang);
            Decision d = v.verifyWithEnvelope(h.wire, e, shown.get(0), shown.subList(1, shown.size()).toArray(new Authority[0])).decision();
            if (d != Decision.PERMIT) return d;
        }
        return Decision.PERMIT;
    }

    public static void main(String[] args) throws Exception {
        Path out = Path.of(args[1]).resolve("parent_list");
        Files.createDirectories(out);
        List<Case> cases = generate();
        if (args[0].equals("policies")) {
            Set<String> policies = new LinkedHashSet<>();
            for (Case k : cases) for (Hop h : k.chain.hops) if (h.lang == Lang.CEDAR) policies.add(h.wire);
            StringBuilder b = new StringBuilder();
            for (String p : policies) b.append(CanonicalJson.write(p)).append('\n');
            Files.writeString(out.resolve("cedar_policies.jsonl"), b.toString());
            return;
        }
        Map<String, Set<String>> engine = ChainExperiment.readEngine(out);
        StringBuilder csv = new StringBuilder("seed,index,artifacts,manipulation,at,contained,parents_bound,parents_unbound\n");
        Map<String, int[]> t = new LinkedHashMap<>();
        for (String kind : KINDS) t.put(kind, new int[6]);
        try (GroundTruthOracle db = new GroundTruthOracle("parent_list", ChainExperiment.ROWS_PER_SCOPE)) {
            for (Case k : cases) {
                List<Eff> effs = new ArrayList<>();
                boolean contained = true;
                for (Hop h : k.chain.hops) {
                    Eff e = ChainExperiment.eff(h, engine, db);
                    effs.add(e);
                    for (int p : h.parents) {
                        contained &= e.within(p < 0 ? ChainExperiment.eff(k.chain.roots.get(-p - 1)) : effs.get(p), h.lang != Lang.SQL);
                    }
                }
                Decision bound = decide(k, true);
                Decision unbound = decide(k, false);
                int[] n = t.get(k.kind);
                n[0]++;
                if (!contained) n[1]++;
                if (!contained && bound == Decision.PERMIT) n[2]++;
                if (!contained && unbound == Decision.PERMIT) n[3]++;
                if (contained && bound != Decision.PERMIT) n[4]++;
                if (contained && unbound != Decision.PERMIT) n[5]++;
                csv.append(k.chain.seed).append(',').append(k.chain.index).append(',').append(k.chain.hops.size()).append(',').append(k.kind)
                        .append(',').append(k.at).append(',').append(contained).append(',').append(bound).append(',').append(unbound).append('\n');
            }
        }
        Files.writeString(out.resolve("parent_list_results.csv"), csv.toString());
        StringBuilder md = new StringBuilder("| Parent list | chains | uncontained | permitted, bound | permitted, unbound | contained refused, bound | contained refused, unbound |\n|---|---|---|---|---|---|---|\n");
        t.forEach((kind, n) -> {
            md.append("| ").append(kind);
            for (int x : n) md.append(" | ").append(x);
            md.append(" |\n");
        });
        Files.writeString(out.resolve("parent_list_summary.md"), md.toString());
        System.out.println(md);
    }
}
