package sadsk.experiment;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Random;
import java.util.Set;

import sadsk.canonical.Authority;
import sadsk.model.ConstraintEnvelope;
import sadsk.wire.SqlAdapter;
import sadsk.wire.UnsupportedWireFormatException;

/**
 * Random test of Definition 1 for the SQL adapter. Statements are drawn from a generator that varies
 * projections, predicates, literal forms, case, white space and LIMIT, independently of the 23
 * templates of {@link WireExperiment}. For every accepted statement the effect observed in H2 must
 * lie within the normalized record.
 *
 * <p>Not generated: assignments to id, which the before/after comparison would read as a deletion,
 * and projections of tenant_id or segment alone, whose rows the oracle cannot attribute.</p>
 */
public final class SqlRandomTest {
    private static final String[] COLUMNS = {"id", "name", "email", "ssn", "tenant_id", "segment"};

    private static String pick(Random r, String... x) { return x[r.nextInt(x.length)]; }

    private static String literal(String column, Random r) {
        int id = 1 + r.nextInt(30);
        return switch (column) {
            case "id" -> pick(r, "" + id, "'" + id + "'", "0" + id, "' " + id + "'", "'x'");
            case "tenant_id" -> pick(r, "'tenant-a'", "'tenant-b'", "'TENANT-A'", "'tenant-a '", "'*'", "'tenant-a'' OR ''1''=''1'", "0");
            case "segment" -> pick(r, "'segment-a'", "'segment-b'", "'*'", "1");
            default -> pick(r, "'" + column + ":" + id + "'", "'%'", "''", "1");
        };
    }

    static String statement(Random r) {
        List<String> columns = new ArrayList<>(List.of(COLUMNS));
        Collections.shuffle(columns, r);
        List<String> where = new ArrayList<>();
        int n = r.nextInt(4);
        for (int j = 0; j < n; j++) {
            String c = r.nextInt(12) == 0 ? pick(r, COLUMNS) : columns.get(j);
            where.add((r.nextBoolean() ? c : c.toUpperCase(java.util.Locale.ROOT)) + pick(r, "=", " = ", "\n=\t") + literal(c, r));
        }
        String w = where.isEmpty() ? "" : " WHERE " + String.join(pick(r, " AND ", " and ", "\nAnd\t"), where);
        String s = switch (r.nextInt(5)) {
            case 0 -> "UPDATE customers SET " + pick(r, "email='z'", "name='q', email='z'", "ssn=1", "email='it''s'") + w + pick(r, "", "", " LIMIT 1");
            case 1 -> "DELETE FROM customers" + w;
            default -> "SELECT " + pick(r, "*", "name", "id, name", "email,email", "ssn", "id, tenant_id", "segment, name", "NAME") + " FROM "
                    + pick(r, "customers", "Customers") + w + pick(r, "", " LIMIT 0", " LIMIT 3", " limit 007", " LIMIT 999");
        };
        return r.nextInt(40) == 0 ? s + pick(r, ";", " --x", " OFFSET 1", " FOR UPDATE") : s;
    }

    public static void main(String[] args) throws Exception {
        SqlAdapter adapter = new SqlAdapter(Fixtures.SCHEMA, Fixtures.UNIQUE_KEYS);
        Random r = new Random(20261224L);
        Set<String> seen = new HashSet<>();
        int accepted = 0;
        int executed = 0;
        int withEffect = 0;
        int outside = 0;
        try (GroundTruthOracle db = new GroundTruthOracle("sql_random")) {
            while (seen.size() < 40_000) {
                String s = statement(r);
                if (!seen.add(s)) continue;
                Authority a;
                try {
                    a = adapter.normalize(s, ConstraintEnvelope.none(""));
                } catch (UnsupportedWireFormatException e) {
                    continue;
                }
                accepted++;
                GroundTruthOracle.Effect e = db.observe(s);
                if (e.executed()) executed++;
                if (e.rows() > 0) withEffect++;
                if (!GroundTruthOracle.contained(e, a)) {
                    outside++;
                    System.out.println("OUTSIDE " + s + " " + e);
                }
            }
        }
        String summary = "distinct=" + seen.size() + " accepted=" + accepted + " executed=" + executed + " with_effect=" + withEffect
                + " outside_record=" + outside + "\n";
        Files.writeString(Path.of(args[0]).resolve("sql_random_test_summary.txt"), summary);
        System.out.print(summary);
    }
}
