package sadsk.conformance;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.util.Map;
import java.util.Set;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import sadsk.canonical.Authority;
import sadsk.model.Action;
import sadsk.model.ConstraintEnvelope;
import sadsk.model.DataPermission;
import sadsk.wire.SqlAdapter;
import sadsk.wire.UnsupportedWireFormatException;

class ExtendedSqlTest {
    static final SqlAdapter A = SqlAdapter.extended(Map.of(
            "orders", new SqlAdapter.TableSpec(Set.of("o_id", "o_w_id", "o_d_id", "o_n"), "o_w_id", "o_d_id", Set.of(Set.of("o_w_id", "o_d_id", "o_id"))),
            "item", new SqlAdapter.TableSpec(Set.of("i_id", "i_price"), null, null, Set.of(Set.of("i_id")))));

    static Authority of(String sql) throws UnsupportedWireFormatException { return A.normalize(sql, ConstraintEnvelope.none("")); }

    @Test
    void theWholeKeyIsNeededForOneRow() throws Exception {
        assertEquals(1, of("SELECT o_n FROM orders WHERE o_w_id = 1 AND o_d_id = 2 AND o_id = 3").maxRows());
        assertEquals(Authority.UNBOUNDED_ROWS, of("SELECT o_n FROM orders WHERE o_w_id = 1 AND o_id = 3").maxRows());
        assertEquals(Authority.UNBOUNDED_ROWS, of("SELECT o_n FROM orders WHERE o_w_id = 1 AND o_d_id = 2 AND o_id >= 3").maxRows());
    }

    @Test
    void rangesAndSortKeysAreReadAndDoNotFixAScope() throws Exception {
        assertEquals(Set.of(new DataPermission("1", "*", "orders", "o_n", Action.READ), new DataPermission("1", "*", "orders", "o_d_id", Action.READ),
                new DataPermission("1", "*", "orders", "o_id", Action.READ)), of("SELECT o_n FROM orders WHERE o_w_id = 1 AND o_d_id < 2 ORDER BY o_id DESC").dataPermissions());
    }

    @Test
    void anIncrementReadsAndAnInsertWritesTheWholeRow() throws Exception {
        assertEquals(Set.of(new DataPermission("1", "2", "orders", "o_n", Action.READ), new DataPermission("1", "2", "orders", "o_n", Action.WRITE)),
                of("UPDATE orders SET o_n = o_n + 1 WHERE o_w_id = 1 AND o_d_id = 2").dataPermissions());
        Authority i = of("INSERT INTO orders (o_id, o_d_id, o_w_id, o_n) VALUES (9, 2, 1, NULL)");
        assertEquals(Set.of(new DataPermission("1", "2", "orders", "*", Action.WRITE)), i.dataPermissions());
        assertEquals(1, i.maxRows());
    }

    @Test
    void aTableWithoutScopeColumnsHasTheWildcard() throws Exception {
        assertEquals(Set.of("*"), Set.of(of("SELECT i_price FROM item WHERE i_id = 3").dataPermissions().iterator().next().tenant()));
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "SELECT o_n FROM orders WHERE o_w_id = 2.0", "SELECT o_n FROM orders WHERE o_w_id = '02'", "SELECT o_n FROM orders WHERE o_w_id = -1",
            "SELECT o_n FROM orders WHERE o_w_id <> 1", "SELECT SUM(o_n) FROM orders WHERE o_w_id = 1", "SELECT o_n FROM orders, item WHERE o_w_id = 1",
            "INSERT INTO orders (o_id, o_w_id) VALUES (1, 1)", "INSERT INTO orders (o_id, o_w_id, o_d_id) VALUES (1, 1, NULL)", "INSERT INTO orders (o_w_id, o_d_id) VALUES (1, 1), (2, 2)",
            "UPDATE orders SET o_w_id = 2 WHERE o_id = 1", "UPDATE orders SET o_n = o_id WHERE o_w_id = 1", "UPDATE orders SET o_n = o_n * 2", "DELETE FROM orders ORDER BY o_id",
            "SELECT o_n FROM orders WHERE o_w_id = 1 AND o_w_id = 2", "SELECT o_n FROM orders ORDER BY 1", "SELECT o_n FROM orders LIMIT 2.5"})
    void refused(String sql) { assertThrows(UnsupportedWireFormatException.class, () -> of(sql)); }
}
