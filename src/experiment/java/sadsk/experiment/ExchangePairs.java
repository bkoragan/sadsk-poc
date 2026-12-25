package sadsk.experiment;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;

import sadsk.canonical.Authority;
import sadsk.canonical.Violation;
import sadsk.experiment.ChainExperiment.Chain;
import sadsk.experiment.ChainExperiment.Eff;
import sadsk.experiment.ChainExperiment.Hop;
import sadsk.experiment.ChainExperiment.Lang;
import sadsk.model.DataPermission;

/**
 * Writes the token exchanges of the chain study for keycloak/evaluate.mjs: one line for each distinct
 * pair of parent scopes and requested scopes among the OAuth hops with one parent. Hops with two
 * parents are left out, because an exchange has one subject token. Columns: parent scopes, requested
 * scopes, whether the request lies within the parent (ground truth, data only), and whether the SADSK
 * record of the request lies within the parent record in the data dimension.
 */
public final class ExchangePairs {
    static String scopes(Authority a) {
        Set<String> s = new TreeSet<>();
        for (DataPermission p : a.dataPermissions()) {
            s.add("customers." + p.column() + "." + p.action().name().toLowerCase(java.util.Locale.ROOT) + ":"
                    + p.tenant().replace("*", "any") + ":" + p.segment().replace("*", "any"));
        }
        return String.join(" ", s);
    }

    public static void main(String[] args) throws Exception {
        Path out = Path.of(args[0]);
        Map<String, Set<String>> engine = ChainExperiment.readEngine(out);
        Set<String> lines = new LinkedHashSet<>();
        int twoParents = 0;
        int noRecord = 0;
        int hops = 0;
        try (GroundTruthOracle db = new GroundTruthOracle("exchange_pairs", ChainExperiment.ROWS_PER_SCOPE)) {
            for (Chain c : ChainExperiment.generate()) {
                List<Eff> effs = new ArrayList<>();
                for (Hop h : c.hops) {
                    Eff e = ChainExperiment.eff(h, engine, db);
                    effs.add(e);
                    if (h.lang != Lang.OAUTH) continue;
                    if (h.parents.size() > 1) { twoParents++; continue; }
                    int p = h.parents.get(0);
                    Authority parent = p < 0 ? c.roots.get(-p - 1).authority() : c.hops.get(p).record;
                    if (parent == null) { noRecord++; continue; }
                    hops++;
                    boolean contained = (p < 0 ? ChainExperiment.eff(c.roots.get(-p - 1)) : effs.get(p)).data.containsAll(e.data);
                    boolean sadsk = !ChainExperiment.VERIFIERS.get(Lang.OAUTH).violatedDimensions(h.record, parent, true).contains(Violation.DATA);
                    lines.add(scopes(parent) + "\t" + scopes(h.record) + "\t" + contained + "\t" + sadsk);
                }
            }
        }
        Path dir = Files.createDirectories(out.resolve("keycloak"));
        Files.writeString(dir.resolve("exchange_pairs.tsv"), String.join("\n", lines) + "\n");
        System.out.println("OAuth hops with one parent " + hops + ", distinct pairs " + lines.size() + ", left out: two parents "
                + twoParents + ", parent outside its grammar " + noRecord);
    }
}
