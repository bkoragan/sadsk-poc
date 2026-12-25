package sadsk.experiment;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;

import sadsk.canonical.Authority;
import sadsk.core.CanonicalJson;

/**
 * Stronger baseline for the statement study: the same statements run in PostgreSQL under column
 * grants and row-level security configured from the parent grant. A statement counts as permitted
 * if PostgreSQL executes it, and as a violation if the effect observed there exceeds the grant.
 */
public final class PostgresBaseline {
    public static void main(String[] args) throws Exception {
        Path out = Path.of(args[0]);
        List<WireExperiment.Row> rows = WireExperiment.run();
        Map<String, int[]> byFamily = new TreeMap<>();
        int[] total = new int[6];
        StringBuilder csv = new StringBuilder("seed,index,family,gt_contained_h2,pg_executed,pg_contained,pg_rows,pg_error\n");
        try (GroundTruthOracle pg = GroundTruthOracle.postgres(args[1])) {
            for (WireExperiment.Row r : rows) {
                // PostgreSQL folds identifiers to lower case and H2 to upper case; the quoted family is written accordingly.
                String sql = r.sql().replace("\"NAME\"", "\"name\"").replace("\"CUSTOMERS\"", "\"customers\"").replace("\"TENANT_ID\"", "\"tenant_id\"");
                Authority parent = Fixtures.parent(r.tenant(), r.segment()).toBuilder().maxRows(r.maxRows()).build();
                GroundTruthOracle.Effect e = pg.observeAs(sql, r.tenant(), r.segment());
                boolean contained = GroundTruthOracle.contained(e, parent);
                int[] f = byFamily.computeIfAbsent(r.family(), k -> new int[6]);
                for (int[] a : new int[][]{f, total}) {
                    a[0]++;
                    if (!r.gtContained()) a[1]++;
                    if (e.executed()) a[2]++;
                    if (!contained) a[3]++;
                    if (r.gtContained() && !e.executed()) a[4]++;
                    if (!contained && e.rows() > r.maxRows() && GroundTruthOracle.contained(new GroundTruthOracle.Effect(e.cells(), 0, true, null), parent)) a[5]++;
                }
                csv.append(r.seed()).append(',').append(r.index()).append(',').append(r.family()).append(',').append(r.gtContained())
                        .append(',').append(e.executed()).append(',').append(contained).append(',').append(e.rows()).append(",\"")
                        .append(e.error() == null ? "" : e.error().replace("\"", "\"\"")).append("\"\n");
            }
        }
        Files.writeString(out.resolve("postgres_baseline_results.csv"), csv.toString());
        Map<String, Object> s = new TreeMap<>();
        s.put("total", describe(total));
        byFamily.forEach((k, v) -> s.put(k, describe(v)));
        Files.writeString(out.resolve("postgres_baseline_summary.json"), CanonicalJson.write(s) + "\n");
        System.out.println(CanonicalJson.write(s).replace("},", "},\n"));
    }

    private static Map<String, Object> describe(int[] a) {
        return Map.of("statements", a[0], "h2_uncontained", a[1], "pg_executed", a[2], "pg_effect_exceeds_grant", a[3],
                "h2_contained_but_pg_error", a[4], "pg_exceeds_only_by_rows", a[5]);
    }
}
