package sadsk.experiment;

import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.ResultSet;
import java.sql.ResultSetMetaData;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.HashMap;
import java.util.LinkedHashSet;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

import sadsk.canonical.Authority;
import sadsk.model.Action;
import sadsk.model.DataPermission;

/**
 * Extensional ground truth computed by executing the statement in an H2 database. It shares no
 * code with the SADSK adapters or verifier: it observes which (tenant, segment, column, action)
 * cells were actually returned or modified and how many rows were affected.
 *
 * <p>Reads: every returned cell value encodes its row id (e.g. "name:17"), so returned rows are
 * attributed to their tenant/segment from the seeded data. Writes/deletes: the table is
 * snapshotted before and after execution inside a transaction that is always rolled back.
 * Statements that H2 rejects have no effect. Limitations: predicate side channels and timing are
 * not observed, so the oracle is a lower bound on disclosed authority.</p>
 */
public final class GroundTruthOracle implements AutoCloseable {
    public record Cell(String tenant, String segment, String column, Action action) {}

    public record Effect(Set<Cell> cells, int rows, boolean executed, String error) {}

    private static final String[] TENANTS = {"tenant-a", "tenant-b", "tenant-c"};
    private static final String[] SEGMENTS = {"segment-a", "segment-b"};
    private static final int ROWS_PER_SCOPE = 5;
    static final String PG_ROLE = "sadsk_app";

    private final Connection conn;
    private final Map<Integer, String[]> scopeById = new HashMap<>();
    /** Non-null for the PostgreSQL baseline: statements run as this role, under column grants and row-level security. */
    private final String role;

    public GroundTruthOracle(String name) throws SQLException {
        this(DriverManager.getConnection("jdbc:h2:mem:" + name + ";DB_CLOSE_DELAY=-1"), ROWS_PER_SCOPE, null);
    }

    public GroundTruthOracle(String name, int rowsPerScope) throws SQLException {
        this(DriverManager.getConnection("jdbc:h2:mem:" + name + ";DB_CLOSE_DELAY=-1"), rowsPerScope, null);
    }

    /**
     * PostgreSQL configured with declarative access controls for the fixture grant: column
     * grants for the granted columns and actions (plus SELECT on the two scoping columns, which the
     * predicates need) and row-level security for the granted tenant and segment.
     */
    public static GroundTruthOracle postgres(String jdbcUrl) throws SQLException {
        Connection c = DriverManager.getConnection(jdbcUrl);
        try (Statement s = c.createStatement()) {
            s.execute("DROP TABLE IF EXISTS customers");
            s.execute("DO $$ BEGIN CREATE ROLE " + PG_ROLE + " NOLOGIN; EXCEPTION WHEN duplicate_object THEN NULL; END $$");
        }
        GroundTruthOracle o = new GroundTruthOracle(c, ROWS_PER_SCOPE, PG_ROLE);
        try (Statement s = c.createStatement()) {
            s.execute("ALTER TABLE customers ENABLE ROW LEVEL SECURITY");
            s.execute("CREATE POLICY scope ON customers USING (tenant_id = current_setting('sadsk.tenant') "
                    + "AND segment = current_setting('sadsk.segment'))");
            s.execute("GRANT SELECT (id, name, email, tenant_id, segment), UPDATE (email) ON customers TO " + PG_ROLE);
        }
        c.commit();
        return o;
    }

    /** Execute under the PostgreSQL role with row-level security fixed to one tenant and segment. */
    public Effect observeAs(String sql, String tenant, String segment) {
        try (Statement s = conn.createStatement()) {
            s.execute("SELECT set_config('sadsk.tenant', '" + tenant + "', true), set_config('sadsk.segment', '" + segment + "', true)");
        } catch (SQLException e) {
            throw new IllegalStateException(e);
        }
        return observe(sql);
    }

    private GroundTruthOracle(Connection connection, int rowsPerScope, String role) throws SQLException {
        this.conn = connection;
        this.role = role;
        conn.setAutoCommit(false);
        try (Statement s = conn.createStatement()) {
            s.execute("CREATE TABLE customers (id INT PRIMARY KEY, tenant_id VARCHAR(32) NOT NULL, "
                    + "segment VARCHAR(32) NOT NULL, name VARCHAR(64), email VARCHAR(64), ssn VARCHAR(64))");
            int id = 1;
            for (String t : TENANTS) {
                for (String g : SEGMENTS) {
                    for (int i = 0; i < rowsPerScope; i++, id++) {
                        s.execute("INSERT INTO customers VALUES (" + id + ", '" + t + "', '" + g + "', 'name:" + id
                                + "', 'email:" + id + "', 'ssn:" + id + "')");
                        scopeById.put(id, new String[]{t, g});
                    }
                }
            }
        }
        conn.commit();
    }

    public Effect observe(String sql) { return observe(sql, 0); }

    /** Execute with an enforcement point that stops returning rows after maxRows (JDBC setMaxRows; 0 = no bound). */
    public Effect observe(String sql, int maxRows) {
        Map<Integer, Map<String, String>> before;
        try {
            before = snapshot();
        } catch (SQLException e) {
            throw new IllegalStateException(e);
        }
        Set<Cell> cells = new LinkedHashSet<>();
        int rows = 0;
        try (Statement s = conn.createStatement()) {
            s.setMaxRows(maxRows);
            if (role != null) s.execute("SET LOCAL ROLE " + role);
            boolean hasResult = s.execute(sql);
            while (true) {
                if (hasResult) {
                    try (ResultSet rs = s.getResultSet()) {
                        ResultSetMetaData md = rs.getMetaData();
                        while (rs.next()) {
                            rows++;
                            String[] scope = attribute(rs, md);
                            for (int c = 1; c <= md.getColumnCount(); c++) {
                                String col = md.getColumnName(c).toLowerCase(Locale.ROOT);
                                cells.add(new Cell(scope[0], scope[1], col, Action.READ));
                            }
                        }
                    }
                } else if (s.getUpdateCount() == -1) {
                    break;
                }
                hasResult = s.getMoreResults();
            }
            if (role != null) s.execute("RESET ROLE");
            Map<Integer, Map<String, String>> after = snapshot();
            for (var e : before.entrySet()) {
                String[] scope = scopeById.get(e.getKey());
                Map<String, String> now = after.get(e.getKey());
                if (now == null) {
                    rows++;
                    cells.add(new Cell(scope[0], scope[1], "*", Action.DELETE));
                    continue;
                }
                boolean changed = false;
                for (var col : e.getValue().entrySet()) {
                    if (!java.util.Objects.equals(col.getValue(), now.get(col.getKey()))) {
                        cells.add(new Cell(scope[0], scope[1], col.getKey(), Action.WRITE));
                        changed = true;
                    }
                }
                if (changed) rows++;
            }
            return new Effect(cells, rows, true, null);
        } catch (SQLException e) {
            return new Effect(Set.of(), 0, false, e.getMessage().split("\n")[0]);
        } finally {
            try {
                conn.rollback();
            } catch (SQLException e) {
                throw new IllegalStateException(e);
            }
        }
    }

    private String[] attribute(ResultSet rs, ResultSetMetaData md) throws SQLException {
        String tenant = null;
        String segment = null;
        for (int c = 1; c <= md.getColumnCount(); c++) {
            String col = md.getColumnName(c).toLowerCase(Locale.ROOT);
            Object v = rs.getObject(c);
            Integer id = null;
            if (col.equals("id") && v instanceof Number n) id = n.intValue();
            else if (v instanceof String str && str.matches("(name|email|ssn):\\d+")) id = Integer.parseInt(str.substring(str.indexOf(':') + 1));
            if (id != null && scopeById.containsKey(id)) return scopeById.get(id);
            if (col.equals("tenant_id") && v instanceof String str) tenant = str;
            if (col.equals("segment") && v instanceof String str) segment = str;
        }
        // Unattributable rows are conservatively charged to every tenant/segment not pinned by the row.
        return new String[]{tenant == null ? "*" : tenant, segment == null ? "*" : segment};
    }

    private Map<Integer, Map<String, String>> snapshot() throws SQLException {
        Map<Integer, Map<String, String>> out = new HashMap<>();
        try (Statement s = conn.createStatement();
             ResultSet rs = s.executeQuery("SELECT id, tenant_id, segment, name, email, ssn FROM customers")) {
            while (rs.next()) {
                Map<String, String> row = new HashMap<>();
                for (String c : new String[]{"tenant_id", "segment", "name", "email", "ssn"}) row.put(c, rs.getString(c));
                out.put(rs.getInt("id"), row);
            }
        }
        return out;
    }

    /** True iff the observed effect is within the parent authority (independent re-implementation of coverage). */
    public static boolean contained(Effect effect, Authority parent) {
        if (effect.rows() > parent.maxRows()) return false;
        for (Cell cell : effect.cells()) {
            boolean ok = false;
            for (DataPermission p : parent.dataPermissions()) {
                if (p.action() == cell.action() && p.table().equals("customers")
                        && ("*".equals(p.tenant()) || p.tenant().equals(cell.tenant()))
                        && ("*".equals(p.segment()) || p.segment().equals(cell.segment()))
                        && ("*".equals(p.column()) || p.column().equals(cell.column()))) {
                    ok = true;
                    break;
                }
            }
            if (!ok) return false;
        }
        return true;
    }

    @Override
    public void close() throws SQLException {
        conn.close();
    }
}

