package sadsk.experiment;

import java.math.BigDecimal;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Random;
import java.util.Set;

import sadsk.wire.SqlAdapter;

/**
 * The five TPC-C transactions (specification 5.11, clause 2), written for this study as sequences of
 * SQL statements on the home warehouse. Each transaction sends its statements through {@link Db} and
 * uses their results, so a refusal ends it.
 */
final class Tpcc {
    private Tpcc() {}

    /** action: read, write or delete; aggregate: SUM or a join, which no profile of the SQL adapter accepts. */
    record Stmt(String name, String table, String action, String sql, boolean aggregate) {}

    interface Db { List<Object[]> run(Stmt s) throws Exception; }

    static final Map<String, SqlAdapter.TableSpec> TABLES = new LinkedHashMap<>();

    private static void table(String name, String tenant, String segment, String columns, String... keys) {
        Set<Set<String>> k = keys.length == 0 ? Set.of() : Set.of(Set.of(keys));
        TABLES.put(name, new SqlAdapter.TableSpec(Set.of(columns.split(" ")), tenant, segment, k));
    }

    static {
        table("warehouse", "w_id", null, "w_id w_name w_street_1 w_city w_state w_zip w_tax w_ytd", "w_id");
        table("district", "d_w_id", "d_id", "d_id d_w_id d_name d_street_1 d_city d_state d_zip d_tax d_ytd d_next_o_id", "d_w_id", "d_id");
        table("customer", "c_w_id", "c_d_id", "c_id c_d_id c_w_id c_first c_middle c_last c_street_1 c_city c_state c_zip c_phone c_since c_credit c_credit_lim c_discount c_balance c_ytd_payment c_payment_cnt c_delivery_cnt c_data", "c_w_id", "c_d_id", "c_id");
        table("history", "h_w_id", "h_d_id", "h_c_id h_c_d_id h_c_w_id h_d_id h_w_id h_date h_amount h_data");
        table("new_order", "no_w_id", "no_d_id", "no_o_id no_d_id no_w_id", "no_w_id", "no_d_id", "no_o_id");
        table("orders", "o_w_id", "o_d_id", "o_id o_d_id o_w_id o_c_id o_entry_d o_carrier_id o_ol_cnt o_all_local", "o_w_id", "o_d_id", "o_id");
        table("order_line", "ol_w_id", "ol_d_id", "ol_o_id ol_d_id ol_w_id ol_number ol_i_id ol_supply_w_id ol_delivery_d ol_quantity ol_amount ol_dist_info", "ol_w_id", "ol_d_id", "ol_o_id", "ol_number");
        table("item", null, null, "i_id i_im_id i_name i_price i_data", "i_id");
        table("stock", "s_w_id", null, "s_i_id s_w_id s_quantity s_dist_01 s_dist_02 s_dist_03 s_dist_04 s_dist_05 s_dist_06 s_dist_07 s_dist_08 s_dist_09 s_dist_10 s_ytd s_order_cnt s_remote_cnt s_data", "s_w_id", "s_i_id");
    }

    static final List<String> KINDS = List.of("new-order", "payment", "order-status", "delivery", "stock-level");

    /** The tables and actions that a transaction needs; what its delegator grants. */
    static Set<String> needs(String kind) {
        return new LinkedHashSet<>(switch (kind) {
            case "new-order" -> List.of("warehouse.read", "district.read", "district.write", "customer.read", "orders.write", "new_order.write", "item.read", "stock.read", "stock.write", "order_line.write");
            case "payment" -> List.of("warehouse.read", "warehouse.write", "district.read", "district.write", "customer.read", "customer.write", "history.write");
            case "order-status" -> List.of("customer.read", "orders.read", "order_line.read");
            case "delivery" -> List.of("new_order.read", "new_order.delete", "orders.read", "orders.write", "order_line.read", "order_line.write", "customer.read", "customer.write");
            case "stock-level" -> List.of("district.read", "order_line.read", "stock.read");
            default -> throw new IllegalArgumentException(kind);
        });
    }

    static int nurand(Random r, int a, int x, int y) { return (((r.nextInt(a + 1) | (x + r.nextInt(y - x + 1))) + 123) % (y - x + 1)) + x; }

    static String last(int n) {
        String[] s = {"BAR", "OUGHT", "ABLE", "PRI", "PRES", "ESE", "ANTI", "CALLY", "ATION", "EING"};
        return s[n / 100] + s[n / 10 % 10] + s[n % 10];
    }

    static final String NOW = "'2026-12-24 12:00:00'";

    private static Stmt q(String name, String table, String action, String sql, Object... args) {
        return new Stmt(name, table, action, String.format(java.util.Locale.ROOT, sql, args), false);
    }

    private static Stmt agg(String name, String table, String sql, Object... args) {
        return new Stmt(name, table, "read", String.format(java.util.Locale.ROOT, sql, args), true);
    }

    static int i(List<Object[]> rows, int col) { return ((Number) rows.get(0)[col]).intValue(); }

    /** @param single replace the two aggregate queries by statements on one table whose results the caller combines */
    static void run(String kind, int w, int d, boolean single, Random r, Db db) throws Exception {
        switch (kind) {
            case "new-order" -> newOrder(w, d, r, db);
            case "payment" -> payment(w, d, r, db);
            case "order-status" -> orderStatus(w, d, r, db);
            case "delivery" -> delivery(w, single, r, db);
            case "stock-level" -> stockLevel(w, d, single, r, db);
            default -> throw new IllegalArgumentException(kind);
        }
    }

    private static void newOrder(int w, int d, Random r, Db db) throws Exception {
        int c = nurand(r, 1023, 1, 3000);
        int n = 5 + r.nextInt(11);
        db.run(q("NO warehouse tax", "warehouse", "read", "SELECT w_tax FROM warehouse WHERE w_id = %d", w));
        int o = i(db.run(q("NO district", "district", "read", "SELECT d_tax, d_next_o_id FROM district WHERE d_w_id = %d AND d_id = %d", w, d)), 1);
        db.run(q("NO next order id", "district", "write", "UPDATE district SET d_next_o_id = %d WHERE d_w_id = %d AND d_id = %d", o + 1, w, d));
        db.run(q("NO customer", "customer", "read", "SELECT c_discount, c_last, c_credit FROM customer WHERE c_w_id = %d AND c_d_id = %d AND c_id = %d", w, d, c));
        db.run(q("NO insert order", "orders", "write", "INSERT INTO orders (o_id, o_d_id, o_w_id, o_c_id, o_entry_d, o_carrier_id, o_ol_cnt, o_all_local) VALUES (%d, %d, %d, %d, %s, NULL, %d, 1)", o, d, w, c, NOW, n));
        db.run(q("NO insert new order", "new_order", "write", "INSERT INTO new_order (no_o_id, no_d_id, no_w_id) VALUES (%d, %d, %d)", o, d, w));
        for (int l = 1; l <= n; l++) {
            int item = nurand(r, 8191, 1, 100000);
            int qty = 1 + r.nextInt(10);
            BigDecimal price = (BigDecimal) db.run(q("NO item", "item", "read", "SELECT i_price, i_name, i_data FROM item WHERE i_id = %d", item)).get(0)[0];
            int s = i(db.run(q("NO stock", "stock", "read", "SELECT s_quantity, s_data, s_dist_%02d FROM stock WHERE s_i_id = %d AND s_w_id = %d", d, item, w)), 0);
            db.run(q("NO update stock", "stock", "write", "UPDATE stock SET s_quantity = %d, s_ytd = s_ytd + %d, s_order_cnt = s_order_cnt + 1 WHERE s_i_id = %d AND s_w_id = %d",
                    s >= qty + 10 ? s - qty : s - qty + 91, qty, item, w));
            db.run(q("NO insert order line", "order_line", "write", "INSERT INTO order_line (ol_o_id, ol_d_id, ol_w_id, ol_number, ol_i_id, ol_supply_w_id, ol_delivery_d, ol_quantity, ol_amount, ol_dist_info) "
                    + "VALUES (%d, %d, %d, %d, %d, %d, NULL, %d, %s, 'dist')", o, d, w, l, item, w, qty, price.multiply(BigDecimal.valueOf(qty))));
        }
    }

    /** Clause 2.5.2.2: 60% of the customers are selected by last name. */
    private static int customer(String tx, String columns, int w, int d, Random r, Db db) throws Exception {
        if (r.nextInt(100) >= 60) {
            int c = nurand(r, 1023, 1, 3000);
            db.run(q(tx + " customer by id", "customer", "read", "SELECT c_id, %s FROM customer WHERE c_w_id = %d AND c_d_id = %d AND c_id = %d", columns, w, d, c));
            return c;
        }
        List<Object[]> rows = db.run(q(tx + " customer by last name", "customer", "read", "SELECT c_id, %s FROM customer WHERE c_w_id = %d AND c_d_id = %d AND c_last = '%s' ORDER BY c_first",
                columns, w, d, last(nurand(r, 255, 0, 999))));
        return ((Number) rows.get((rows.size() - 1) / 2)[0]).intValue();
    }

    private static void payment(int w, int d, Random r, Db db) throws Exception {
        String h = BigDecimal.valueOf(100 + r.nextInt(499901), 2).toPlainString();
        db.run(q("P warehouse", "warehouse", "read", "SELECT w_name, w_street_1, w_city, w_state, w_zip FROM warehouse WHERE w_id = %d", w));
        db.run(q("P update warehouse", "warehouse", "write", "UPDATE warehouse SET w_ytd = w_ytd + %s WHERE w_id = %d", h, w));
        db.run(q("P district", "district", "read", "SELECT d_name, d_street_1, d_city, d_state, d_zip FROM district WHERE d_w_id = %d AND d_id = %d", w, d));
        db.run(q("P update district", "district", "write", "UPDATE district SET d_ytd = d_ytd + %s WHERE d_w_id = %d AND d_id = %d", h, w, d));
        int c = customer("P", "c_first, c_middle, c_last, c_street_1, c_city, c_state, c_zip, c_phone, c_since, c_credit_lim, c_discount, c_balance", w, d, r, db);
        String credit = (String) db.run(q("P customer credit", "customer", "read", "SELECT c_credit, c_data FROM customer WHERE c_w_id = %d AND c_d_id = %d AND c_id = %d", w, d, c)).get(0)[0];
        String set = "c_balance = c_balance - " + h + ", c_ytd_payment = c_ytd_payment + " + h + ", c_payment_cnt = c_payment_cnt + 1";
        if (credit.equals("BC")) {
            db.run(q("P update customer (bad credit)", "customer", "write", "UPDATE customer SET %s, c_data = '%s' WHERE c_w_id = %d AND c_d_id = %d AND c_id = %d", set, c + " " + d + " " + w + " " + h, w, d, c));
        } else db.run(q("P update customer", "customer", "write", "UPDATE customer SET %s WHERE c_w_id = %d AND c_d_id = %d AND c_id = %d", set, w, d, c));
        db.run(q("P insert history", "history", "write", "INSERT INTO history (h_c_id, h_c_d_id, h_c_w_id, h_d_id, h_w_id, h_date, h_amount, h_data) VALUES (%d, %d, %d, %d, %d, %s, %s, 'w d')", c, d, w, d, w, NOW, h));
    }

    private static void orderStatus(int w, int d, Random r, Db db) throws Exception {
        int c = customer("OS", "c_first, c_middle, c_last, c_balance", w, d, r, db);
        int o = i(db.run(q("OS last order", "orders", "read", "SELECT o_id, o_carrier_id, o_entry_d FROM orders WHERE o_w_id = %d AND o_d_id = %d AND o_c_id = %d ORDER BY o_id DESC LIMIT 1", w, d, c)), 0);
        db.run(q("OS order lines", "order_line", "read", "SELECT ol_i_id, ol_supply_w_id, ol_quantity, ol_amount, ol_delivery_d FROM order_line WHERE ol_w_id = %d AND ol_d_id = %d AND ol_o_id = %d", w, d, o));
    }

    private static void delivery(int w, boolean single, Random r, Db db) throws Exception {
        int carrier = 1 + r.nextInt(10);
        for (int d = 1; d <= 10; d++) {
            int o = i(db.run(q("D oldest new order", "new_order", "read", "SELECT no_o_id FROM new_order WHERE no_w_id = %d AND no_d_id = %d ORDER BY no_o_id LIMIT 1", w, d)), 0);
            db.run(q("D delete new order", "new_order", "delete", "DELETE FROM new_order WHERE no_w_id = %d AND no_d_id = %d AND no_o_id = %d", w, d, o));
            int c = i(db.run(q("D order", "orders", "read", "SELECT o_c_id FROM orders WHERE o_w_id = %d AND o_d_id = %d AND o_id = %d", w, d, o)), 0);
            db.run(q("D update order", "orders", "write", "UPDATE orders SET o_carrier_id = %d WHERE o_w_id = %d AND o_d_id = %d AND o_id = %d", carrier, w, d, o));
            db.run(q("D update order lines", "order_line", "write", "UPDATE order_line SET ol_delivery_d = %s WHERE ol_w_id = %d AND ol_d_id = %d AND ol_o_id = %d", NOW, w, d, o));
            BigDecimal sum = BigDecimal.ZERO;
            if (single) {
                for (Object[] x : db.run(q("D amounts (rewritten)", "order_line", "read", "SELECT ol_amount FROM order_line WHERE ol_w_id = %d AND ol_d_id = %d AND ol_o_id = %d", w, d, o))) sum = sum.add((BigDecimal) x[0]);
            } else sum = (BigDecimal) db.run(agg("D sum of amounts", "order_line", "SELECT SUM(ol_amount) FROM order_line WHERE ol_w_id = %d AND ol_d_id = %d AND ol_o_id = %d", w, d, o)).get(0)[0];
            db.run(q("D update customer", "customer", "write", "UPDATE customer SET c_balance = c_balance + %s, c_delivery_cnt = c_delivery_cnt + 1 WHERE c_w_id = %d AND c_d_id = %d AND c_id = %d", sum, w, d, c));
        }
    }

    private static void stockLevel(int w, int d, boolean single, Random r, Db db) throws Exception {
        int t = 10 + r.nextInt(11);
        int o = i(db.run(q("SL district", "district", "read", "SELECT d_next_o_id FROM district WHERE d_w_id = %d AND d_id = %d", w, d)), 0);
        if (!single) {
            db.run(agg("SL low stock", "stock", "SELECT COUNT(DISTINCT s_i_id) FROM order_line, stock WHERE ol_w_id = %d AND ol_d_id = %d AND ol_o_id < %d AND ol_o_id >= %d AND s_w_id = %d AND s_i_id = ol_i_id AND s_quantity < %d", w, d, o, o - 20, w, t));
            return;
        }
        Set<Integer> items = new LinkedHashSet<>();
        for (Object[] x : db.run(q("SL recent items (rewritten)", "order_line", "read", "SELECT ol_i_id FROM order_line WHERE ol_w_id = %d AND ol_d_id = %d AND ol_o_id < %d AND ol_o_id >= %d", w, d, o, o - 20))) items.add(((Number) x[0]).intValue());
        for (int item : items) db.run(q("SL stock of item (rewritten)", "stock", "read", "SELECT s_quantity FROM stock WHERE s_w_id = %d AND s_i_id = %d AND s_quantity < %d", w, item, t));
    }
}
