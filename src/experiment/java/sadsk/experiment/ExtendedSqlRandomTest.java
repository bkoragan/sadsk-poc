package sadsk.experiment;

import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Random;
import java.util.Set;

import sadsk.canonical.Authority;
import sadsk.model.Action;
import sadsk.model.ConstraintEnvelope;
import sadsk.wire.SqlAdapter;
import sadsk.wire.UnsupportedWireFormatException;

/**
 * Random statements for the extended SQL profile on the TPC-C database. Every statement that the
 * adapter accepts and PostgreSQL executes must return or change only rows of the warehouse and
 * district in its record, and no more rows than the record states.
 */
final class ExtendedSqlRandomTest {
    private ExtendedSqlRandomTest() {}

    static final int N = 20_000;

    static String pick(Random r, String... of) { return of[r.nextInt(of.length)]; }

    static String value(Random r) { return pick(r, "1", "2", "'1'", "3", "10", "-1", "2.0", "'2'", "7", "NULL"); }

    static String statement(Random r) {
        // Small tables; every table has a warehouse, a district and a number.
        String[] t = pick(r, "district d_w_id d_id d_next_o_id d_ytd", "new_order no_w_id no_d_id no_o_id no_o_id", "warehouse w_id w_tax w_ytd w_ytd").split(" ");
        List<String> where = new ArrayList<>();
        int n = r.nextInt(5);
        for (int i = 0; i < n; i++) where.add(t[1 + r.nextInt(4)] + " " + pick(r, "=", "=", "=", "=", "<", ">=", ">", "<=", "<>") + " " + value(r));
        String w = where.isEmpty() ? "" : " WHERE " + String.join(pick(r, " AND ", " AND ", " AND ", " AND ", " AND ", " OR "), where);
        return switch (r.nextInt(4)) {
            case 0, 1 -> "SELECT " + t[1 + r.nextInt(4)] + ", " + t[1 + r.nextInt(4)] + " FROM " + t[0] + w + pick(r, "", "", " ORDER BY " + t[1 + r.nextInt(4)] + pick(r, "", " DESC", ", 1"))
                    + pick(r, "", " LIMIT " + r.nextInt(20), " LIMIT 5 OFFSET 2");
            case 2 -> "UPDATE " + t[0] + " SET " + t[4] + " = " + pick(r, t[4] + pick(r, " + ", " - ", " * ") + value(r), value(r), t[3]) + w;
            default -> r.nextBoolean() ? "DELETE FROM " + t[0] + w
                    : "INSERT INTO new_order (no_w_id, no_d_id" + pick(r, ", no_o_id", ", no_o_id", "") + ") VALUES (" + value(r) + ", " + value(r) + pick(r, ", 9000", ", 9000 + 1", "") + ")";
        };
    }

    static void run(Connection db, Path out) throws Exception {
        SqlAdapter a = SqlAdapter.extended(Tpcc.TABLES);
        Random r = new Random(31_0);
        Set<String> seen = new HashSet<>();
        int accepted = 0;
        int executed = 0;
        int effect = 0;
        int outside = 0;
        while (seen.size() < N) {
            String sql = statement(r);
            if (!seen.add(sql)) continue;
            Authority x;
            try {
                x = a.normalize(sql, ConstraintEnvelope.none(""));
            } catch (UnsupportedWireFormatException e) {
                continue;
            }
            accepted++;
            var p = x.dataPermissions().iterator().next();
            String action = sql.startsWith("SELECT") ? "read" : sql.startsWith("DELETE") ? "delete" : "write";
            List<String[]> rows;
            try {
                rows = EndToEnd.observe(new Tpcc.Stmt("random", p.table(), action, sql, false));
            } catch (SQLException e) {
                db.rollback();
                continue;
            }
            db.rollback();
            executed++;
            if (!rows.isEmpty()) effect++;
            boolean bad = rows.size() > x.maxRows() || x.dataPermissions().stream().noneMatch(q -> q.action() == Action.valueOf(action.toUpperCase(java.util.Locale.ROOT)));
            for (String[] row : rows) for (var q : x.dataPermissions()) {
                bad |= !q.tenant().equals("*") && !q.tenant().equals(row[0]) || !q.segment().equals("*") && !q.segment().equals(row[1]);
            }
            if (bad) { outside++; System.out.println("OUTSIDE " + sql + " " + x.dataPermissions() + " " + rows.size()); }
        }
        String s = "Extended SQL profile, random statements on PostgreSQL: distinct " + N + ", accepted " + accepted + ", executed " + executed
                + ", with an effect " + effect + ", outside the record " + outside + "\n";
        Files.writeString(out.resolve("extended_sql_random_test.txt"), s);
        System.out.println(s);
    }
}
