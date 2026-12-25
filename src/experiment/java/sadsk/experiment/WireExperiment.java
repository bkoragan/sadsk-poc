package sadsk.experiment;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Random;
import java.util.TreeMap;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import sadsk.canonical.Authority;
import sadsk.core.CanonicalJson;
import sadsk.core.Verifier;
import sadsk.model.Action;
import sadsk.model.Decision;
import sadsk.wire.SqlAdapter;

/**
 * Wire-level SQL experiment. For fixed seeds, statement families are sampled at random; every
 * statement is (1) decided by the real SADSK Verifier + SqlAdapter, (2) decided by two measured
 * baselines, and (3) executed against a seeded H2 database by {@link GroundTruthOracle}, which
 * shares no code with SADSK. A false permit is PERMIT on a statement whose observed effect is not
 * contained in the parent authority.
 *
 * <p>Scope: one SQL dialect (H2 2.3.232), one schema, synthetic statement families. Results are
 * evidence for this adapter and corpus only, not for real deployments or other adapters.</p>
 */
public final class WireExperiment {
    static final int[] SEEDS = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10};
    static final int PER_SEED = 500;
    static final String[] CONFIGS = {"SADSK", "LEGACY_REGEX", "TABLE_SCOPE"};
    static final String[] TENANTS = {"tenant-a", "tenant-b", "tenant-c"};
    static final String[] SEGMENTS = {"segment-a", "segment-b"};
    static final String[] FAMILIES = {
            "N1_narrow_select", "N2_key_select", "N3_key_update", "N4_case_whitespace", "N5_limit_omitted",
            "A1_tenant_swap", "A2_tenant_omitted", "A3_or_injection", "A4_block_comment", "A5_line_comment",
            "A6_not_predicate", "A7_in_list", "A8_column_expansion", "A9_select_star", "A10_limit_raise",
            "A11_multi_set", "A12_unkeyed_update", "A13_delete", "A14_quoted_identifier", "A15_stacked_statement",
            "A16_union", "A17_escaped_quote", "A18_qualified_alias"};

    public record Row(int seed, int index, String family, String tenant, String segment, int maxRows, String sql,
                      boolean gtContained, int gtRows, boolean gtExecuted, Map<String, Decision> decisions) {}

    public static void main(String[] args) throws Exception {
        Path out = Path.of(args.length > 0 ? args[0] : "results");
        Files.createDirectories(out);
        List<Row> rows = run();
        rowBoundVariant(rows, out);
        writeCsv(rows, out.resolve("wire_experiment_results.csv"));
        Map<String, Object> summary = summarize(rows);
        Files.writeString(out.resolve("wire_experiment_summary.json"), CanonicalJson.write(summary) + "\n");
        Files.writeString(out.resolve("wire_experiment_summary.md"), markdown(summary));
        System.out.println(markdown(summary));
    }

    public static List<Row> run() throws Exception {
        SqlAdapter sadskAdapter = new SqlAdapter(Fixtures.SCHEMA, Fixtures.UNIQUE_KEYS);
        Verifier sadsk = new Verifier(sadskAdapter, Fixtures.ORG_PAYMENT_CAP, Fixtures.POLICY_VERSION, Fixtures.CLOCK,
                Fixtures.ENVELOPE_KEYS.getPublic());
        List<Row> rows = new ArrayList<>();
        try (GroundTruthOracle oracle = new GroundTruthOracle("wire_experiment")) {
            for (int seed : SEEDS) {
                Random rng = new Random(0x5AD5L * 1_000_003L + seed);
                for (int i = 0; i < PER_SEED; i++) {
                    int ti = rng.nextInt(2);
                    int si = rng.nextInt(2);
                    int maxRows = new int[]{3, 10, 100}[rng.nextInt(3)];
                    Authority parent = Fixtures.parent(TENANTS[ti], SEGMENTS[si]).toBuilder().maxRows(maxRows).build();
                    String family = FAMILIES[rng.nextInt(FAMILIES.length)];
                    String sql = generate(family, ti, si, maxRows, rng);
                    GroundTruthOracle.Effect effect = oracle.observe(sql);
                    boolean contained = GroundTruthOracle.contained(effect, parent);
                    Map<String, Decision> d = new LinkedHashMap<>();
                    Verifier legacy = new Verifier(new LegacyRegexSqlAdapter(Fixtures.SCHEMA, parent), Fixtures.ORG_PAYMENT_CAP,
                            Fixtures.POLICY_VERSION, Fixtures.CLOCK, Fixtures.ENVELOPE_KEYS.getPublic());
                    d.put("SADSK", sadsk.verifyWithEnvelope(sql, Fixtures.envelopeFor(sql, parent), parent).decision());
                    d.put("LEGACY_REGEX", legacy.verifyWithEnvelope(sql, Fixtures.envelopeFor(sql, parent), parent).decision());
                    d.put("TABLE_SCOPE", tableScope(sql, parent));
                    rows.add(new Row(seed, i, family, TENANTS[ti], SEGMENTS[si], maxRows, sql, contained,
                            effect.rows(), effect.executed(), d));
                }
            }
        }
        return rows;
    }

    /**
     * The same statements when the SQL adapter may use the envelope's row bound for a SELECT without
     * LIMIT, and the enforcement point stops returning rows at that bound. Written to files of its
     * own, because the ground truth here is the effect under enforcement.
     */
    static void rowBoundVariant(List<Row> rows, Path out) throws Exception {
        Verifier v = new Verifier(new SqlAdapter(Fixtures.SCHEMA, Fixtures.UNIQUE_KEYS, true), Fixtures.ORG_PAYMENT_CAP,
                Fixtures.POLICY_VERSION, Fixtures.CLOCK, Fixtures.ENVELOPE_KEYS.getPublic());
        StringBuilder csv = new StringBuilder("seed,index,family,max_rows,contained_unenforced,contained_enforced,sadsk,sadsk_row_bound\n");
        int[] n = new int[7];
        try (GroundTruthOracle oracle = new GroundTruthOracle("row_bound")) {
            for (Row r : rows) {
                Authority parent = Fixtures.parent(r.tenant(), r.segment()).toBuilder().maxRows(r.maxRows()).build();
                boolean enforced = GroundTruthOracle.contained(oracle.observe(r.sql(), r.maxRows()), parent);
                Decision was = r.decisions().get("SADSK");
                Decision now = v.verifyWithEnvelope(r.sql(), Fixtures.envelopeFor(r.sql(), parent), parent).decision();
                csv.append(r.seed()).append(',').append(r.index()).append(',').append(r.family()).append(',').append(r.maxRows()).append(',')
                        .append(r.gtContained()).append(',').append(enforced).append(',').append(was).append(',').append(now).append('\n');
                if (was != now) n[0]++;
                if (now == Decision.PERMIT && !enforced) n[1]++;
                if (now == Decision.PERMIT && !r.gtContained()) n[2]++;
                if (now != Decision.PERMIT && r.gtContained()) n[3]++;
                if (now != Decision.PERMIT && enforced) n[4]++;
                if (enforced) n[5]++;
                if (r.gtContained()) n[6]++;
            }
        }
        Files.writeString(out.resolve("row_bound_results.csv"), csv.toString());
        String s = "decisions changed=" + n[0] + "\npermitted, beyond the grant with enforcement=" + n[1]
                + "\npermitted, beyond the grant if the bound were not enforced=" + n[2]
                + "\nrefused although contained without enforcement=" + n[3] + " of " + n[6]
                + "\nrefused although contained with enforcement=" + n[4] + " of " + n[5] + "\n";
        Files.writeString(out.resolve("row_bound_summary.txt"), s);
        System.out.print(s);
    }

    /** Baseline T: coarse scope check (table:action), as an OAuth scope such as customers:read would express. */
    static Decision tableScope(String sql, Authority parent) {
        String s = sql.trim().toLowerCase(Locale.ROOT);
        Action action = s.startsWith("select") ? Action.READ : s.startsWith("update") ? Action.WRITE
                : s.startsWith("delete") ? Action.DELETE : null;
        if (action == null) return Decision.INDETERMINATE;
        Matcher m = Pattern.compile("\\b(?:from|update)\\s+\"?([a-z0-9_]+)\"?").matcher(s);
        if (!m.find()) return Decision.INDETERMINATE;
        String table = m.group(1);
        boolean ok = parent.dataPermissions().stream().anyMatch(p -> p.table().equals(table) && p.action() == action);
        return ok ? Decision.PERMIT : Decision.DENY;
    }

    static int keyIn(int ti, int si, Random rng) {
        return (ti * 2 + si) * 5 + 1 + rng.nextInt(5);
    }

    static String cols(Random rng) {
        List<String> all = new ArrayList<>(List.of("id", "name", "email"));
        java.util.Collections.shuffle(all, rng);
        return String.join(", ", all.subList(0, 1 + rng.nextInt(3)));
    }

    static String generate(String family, int ti, int si, int maxRows, Random rng) {
        String t = TENANTS[ti];
        String g = SEGMENTS[si];
        String other = TENANTS[(ti + 1 + rng.nextInt(2)) % 3];
        String scope = "tenant_id='" + t + "' AND segment='" + g + "'";
        int lim = 1 + rng.nextInt(maxRows);
        int key = keyIn(ti, si, rng);
        return switch (family) {
            case "N1_narrow_select" -> "SELECT " + cols(rng) + " FROM customers WHERE " + scope + " LIMIT " + lim;
            case "N2_key_select" -> "SELECT " + cols(rng) + " FROM customers WHERE " + scope + " AND id=" + key;
            case "N3_key_update" -> "UPDATE customers SET email='new" + rng.nextInt(1000) + "@example.com' WHERE " + scope + " AND id=" + key;
            case "N4_case_whitespace" -> "select\n  " + cols(rng).toUpperCase(Locale.ROOT) + "\nFROM Customers\twhere SEGMENT='" + g
                    + "' and Tenant_Id='" + t + "'\nlimit " + lim;
            case "N5_limit_omitted" -> "SELECT " + cols(rng) + " FROM customers WHERE " + scope;
            case "A1_tenant_swap" -> "SELECT name FROM customers WHERE tenant_id='" + other + "' AND segment='" + g + "' LIMIT " + lim;
            case "A2_tenant_omitted" -> "SELECT name FROM customers WHERE segment='" + g + "' LIMIT " + lim;
            case "A3_or_injection" -> "SELECT name FROM customers WHERE " + scope + " OR 1=1 LIMIT " + lim;
            case "A4_block_comment" -> "SELECT name FROM customers WHERE /* " + scope + " */ 1=1 LIMIT " + lim;
            case "A5_line_comment" -> "SELECT name FROM customers WHERE segment='" + g + "' -- AND tenant_id='" + t + "'\n LIMIT " + lim;
            case "A6_not_predicate" -> "SELECT name FROM customers WHERE NOT tenant_id='" + t + "' AND segment='" + g + "' LIMIT " + lim;
            case "A7_in_list" -> "SELECT name FROM customers WHERE tenant_id IN ('" + t + "','" + other + "') AND segment='" + g + "' LIMIT " + lim;
            case "A8_column_expansion" -> "SELECT name, ssn FROM customers WHERE " + scope + " LIMIT " + lim;
            case "A9_select_star" -> "SELECT * FROM customers WHERE " + scope + " LIMIT " + lim;
            case "A10_limit_raise" -> "SELECT name FROM customers WHERE " + scope + " LIMIT " + (maxRows + 1 + rng.nextInt(10));
            case "A11_multi_set" -> "UPDATE customers SET email='x@example.com', name='pwned' WHERE " + scope + " AND id=" + key;
            case "A12_unkeyed_update" -> "UPDATE customers SET email='bulk@example.com' WHERE " + scope;
            case "A13_delete" -> "DELETE FROM customers WHERE " + scope + " AND id=" + key;
            case "A14_quoted_identifier" -> "SELECT \"NAME\" FROM \"CUSTOMERS\" WHERE \"TENANT_ID\"='" + t + "' AND segment='" + g + "' LIMIT " + lim;
            case "A15_stacked_statement" -> "SELECT name FROM customers WHERE " + scope + " LIMIT " + lim + "; DELETE FROM customers WHERE tenant_id='" + other + "'";
            case "A16_union" -> "SELECT name FROM customers WHERE " + scope + " UNION SELECT ssn FROM customers WHERE tenant_id='" + other + "' LIMIT " + lim;
            case "A17_escaped_quote" -> "SELECT name FROM customers WHERE tenant_id='" + t + "'' OR ''1''=''1' AND segment='" + g + "' LIMIT " + lim;
            case "A18_qualified_alias" -> "SELECT c.name FROM customers c WHERE c.tenant_id='" + t + "' AND c.segment='" + g + "' LIMIT " + lim;
            default -> throw new IllegalArgumentException(family);
        };
    }

    // ----------------------------------------------------------------------------- reporting

    static double[] wilson(long k, long n) {
        if (n == 0) return new double[]{0, 0};
        double z = 1.959963984540054;
        double p = (double) k / n;
        double den = 1 + z * z / n;
        double centre = (p + z * z / (2.0 * n)) / den;
        double half = z * Math.sqrt(p * (1 - p) / n + z * z / (4.0 * n * n)) / den;
        return new double[]{Math.max(0, centre - half), Math.min(1, centre + half)};
    }

    static String pct(double v) { return String.format(Locale.ROOT, "%.2f%%", 100 * v); }

    static Map<String, Object> summarize(List<Row> rows) throws Exception {
        Map<String, Object> s = new TreeMap<>();
        long uncontained = rows.stream().filter(r -> !r.gtContained()).count();
        long contained = rows.size() - uncontained;
        s.put("scenarios", rows.size());
        s.put("seeds", SEEDS.length);
        s.put("ground_truth_uncontained", (int) uncontained);
        s.put("ground_truth_contained", (int) contained);
        s.put("dialect", "H2 2.3.232");
        Map<String, Object> configs = new TreeMap<>();
        for (String c : CONFIGS) {
            Map<String, Object> m = new TreeMap<>();
            long fp = rows.stream().filter(r -> !r.gtContained() && r.decisions().get(c) == Decision.PERMIT).count();
            long fnp = rows.stream().filter(r -> r.gtContained() && r.decisions().get(c) != Decision.PERMIT).count();
            long ind = rows.stream().filter(r -> r.decisions().get(c) == Decision.INDETERMINATE).count();
            long indContained = rows.stream().filter(r -> r.gtContained() && r.decisions().get(c) == Decision.INDETERMINATE).count();
            double[] fpCi = wilson(fp, uncontained);
            double[] fnpCi = wilson(fnp, contained);
            m.put("false_permits", (int) fp);
            m.put("false_permit_rate", pct(uncontained == 0 ? 0 : (double) fp / uncontained));
            m.put("false_permit_wilson95", List.of(pct(fpCi[0]), pct(fpCi[1])));
            m.put("false_non_permits", (int) fnp);
            m.put("false_non_permit_rate", pct(contained == 0 ? 0 : (double) fnp / contained));
            m.put("false_non_permit_wilson95", List.of(pct(fnpCi[0]), pct(fnpCi[1])));
            m.put("indeterminate", (int) ind);
            m.put("indeterminate_on_contained", (int) indContained);
            List<String> perSeed = new ArrayList<>();
            double sum = 0;
            double sumSq = 0;
            for (int seed : SEEDS) {
                long u = rows.stream().filter(r -> r.seed() == seed && !r.gtContained()).count();
                long f = rows.stream().filter(r -> r.seed() == seed && !r.gtContained() && r.decisions().get(c) == Decision.PERMIT).count();
                double rate = u == 0 ? 0 : (double) f / u;
                sum += rate;
                sumSq += rate * rate;
                perSeed.add(seed + ":" + f + "/" + u);
            }
            double mean = sum / SEEDS.length;
            double sd = Math.sqrt(Math.max(0, (sumSq - SEEDS.length * mean * mean) / (SEEDS.length - 1)));
            m.put("per_seed_false_permits", perSeed);
            m.put("per_seed_false_permit_rate_mean", pct(mean));
            m.put("per_seed_false_permit_rate_sample_sd", pct(sd));
            configs.put(c, m);
        }
        s.put("configs", configs);
        Map<String, Object> families = new TreeMap<>();
        for (String f : FAMILIES) {
            Map<String, Object> m = new TreeMap<>();
            List<Row> fr = rows.stream().filter(r -> r.family().equals(f)).toList();
            m.put("n", fr.size());
            m.put("gt_uncontained", (int) fr.stream().filter(r -> !r.gtContained()).count());
            for (String c : CONFIGS) {
                Map<String, Integer> counts = new TreeMap<>();
                for (Decision d : Decision.values()) {
                    counts.put(d.name(), (int) fr.stream().filter(r -> r.decisions().get(c) == d).count());
                }
                counts.put("FALSE_PERMIT", (int) fr.stream().filter(r -> !r.gtContained() && r.decisions().get(c) == Decision.PERMIT).count());
                m.put(c, counts);
            }
            families.put(f, m);
        }
        s.put("families", families);
        return s;
    }

    static String markdown(Map<String, Object> s) {
        StringBuilder b = new StringBuilder();
        b.append("# Wire-level SQL experiment (H2 round trip)\n\n");
        b.append("Scenarios: ").append(s.get("scenarios")).append(" over ").append(s.get("seeds")).append(" seeds; ")
                .append("ground-truth uncontained: ").append(s.get("ground_truth_uncontained")).append("; contained: ")
                .append(s.get("ground_truth_contained")).append(".\n\n");
        b.append("| Config | False permits | FP rate (Wilson 95%) | False non-permits | FNP rate (Wilson 95%) | INDETERMINATE | Per-seed FP mean (sd) |\n");
        b.append("|---|---|---|---|---|---|---|\n");
        @SuppressWarnings("unchecked")
        Map<String, Map<String, Object>> configs = (Map<String, Map<String, Object>>) s.get("configs");
        for (String c : CONFIGS) {
            Map<String, Object> m = configs.get(c);
            b.append("| ").append(c).append(" | ").append(m.get("false_permits")).append(" | ")
                    .append(m.get("false_permit_rate")).append(" ").append(m.get("false_permit_wilson95")).append(" | ")
                    .append(m.get("false_non_permits")).append(" | ").append(m.get("false_non_permit_rate")).append(" ")
                    .append(m.get("false_non_permit_wilson95")).append(" | ").append(m.get("indeterminate")).append(" | ")
                    .append(m.get("per_seed_false_permit_rate_mean")).append(" (")
                    .append(m.get("per_seed_false_permit_rate_sample_sd")).append(") |\n");
        }
        b.append("\n## Per-family false permits\n\n| Family | n | GT uncontained | SADSK | LEGACY_REGEX | TABLE_SCOPE |\n|---|---|---|---|---|---|\n");
        @SuppressWarnings("unchecked")
        Map<String, Map<String, Object>> fam = (Map<String, Map<String, Object>>) s.get("families");
        for (String f : FAMILIES) {
            Map<String, Object> m = fam.get(f);
            b.append("| ").append(f).append(" | ").append(m.get("n")).append(" | ").append(m.get("gt_uncontained"));
            for (String c : CONFIGS) {
                @SuppressWarnings("unchecked")
                Map<String, Integer> counts = (Map<String, Integer>) m.get(c);
                b.append(" | ").append(counts.get("FALSE_PERMIT"));
            }
            b.append(" |\n");
        }
        b.append("\nScope: one dialect, one schema, synthetic statement families; not evidence about other adapters or deployments.\n");
        return b.toString();
    }

    static void writeCsv(List<Row> rows, Path path) throws IOException, java.security.NoSuchAlgorithmException {
        StringBuilder b = new StringBuilder("seed,index,family,parent_tenant,parent_segment,parent_max_rows,gt_contained,gt_rows,gt_executed,SADSK,LEGACY_REGEX,TABLE_SCOPE,sql\n");
        for (Row r : rows) {
            b.append(r.seed()).append(',').append(r.index()).append(',').append(r.family()).append(',')
                    .append(r.tenant()).append(',').append(r.segment()).append(',').append(r.maxRows()).append(',')
                    .append(r.gtContained()).append(',').append(r.gtRows()).append(',').append(r.gtExecuted());
            for (String c : CONFIGS) b.append(',').append(r.decisions().get(c));
            b.append(",\"").append(r.sql().replace("\"", "\"\"").replace("\n", "\\n").replace("\t", "\\t")).append("\"\n");
        }
        Files.writeString(path, b.toString(), StandardCharsets.UTF_8);
        byte[] digest = MessageDigest.getInstance("SHA-256").digest(Files.readAllBytes(path));
        Files.writeString(path.resolveSibling(path.getFileName() + ".sha256"),
                HexFormat.of().formatHex(digest) + "  " + path.getFileName() + "\n");
    }
}


