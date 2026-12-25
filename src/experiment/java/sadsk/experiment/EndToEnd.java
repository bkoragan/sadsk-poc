package sadsk.experiment;

import java.io.BufferedReader;
import java.io.BufferedWriter;
import java.io.InputStreamReader;
import java.io.OutputStreamWriter;
import java.math.BigDecimal;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Savepoint;
import java.sql.Statement;
import java.time.Clock;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.Collection;
import java.util.Collections;
import java.util.EnumSet;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Random;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Collectors;

import sadsk.canonical.Authority;
import sadsk.canonical.Violation;
import sadsk.core.CanonicalJson;
import sadsk.core.ChainVerifier;
import sadsk.core.Coverage;
import sadsk.core.SignedEnvelope;
import sadsk.core.Verifier;
import sadsk.model.Action;
import sadsk.model.ConstraintEnvelope;
import sadsk.model.DataPermission;
import sadsk.model.Decision;
import sadsk.wire.AuthorityAdapter;
import sadsk.wire.CedarAdapter;
import sadsk.wire.OAuthTokenExchangeAdapter;
import sadsk.wire.SqlAdapter;
import sadsk.wire.UnsupportedWireFormatException;

/**
 * End-to-end study. A user grants a planner a Keycloak token; the coordinator exchanges it for a
 * narrower one; Cedar policies delegate tables to a worker agent; the worker runs TPC-C transactions
 * in PostgreSQL. Three stacks decide the same work with the same real systems:
 *
 * <ul>
 *   <li>DEFAULT: Keycloak with default behavior; the tool checks token scope and Cedar policy for the
 *       table, action, warehouse and district that the caller declares; PostgreSQL without row security;</li>
 *   <li>STRICT: also Keycloak's narrowing policy and PostgreSQL row-level security for the declared
 *       warehouse and district;</li>
 *   <li>GATEWAY: the systems of DEFAULT behind a gateway that normalizes every artifact, computes and
 *       signs the weakest sufficient envelope, refuses what it cannot cover and enforces the bounds.</li>
 * </ul>
 *
 * The ground truth is what PostgreSQL returns or changes, compared with the limits that the
 * generator put into the grants issued before the attacked step.
 */
public final class EndToEnd {
    enum Stack { DEFAULT, STRICT, GATEWAY }

    static final String AUD = "https://tools.example.com/tpcc";
    static final String WORKER = "worker";
    static final int WAREHOUSES = 2;
    static final int PER_GROUP = 100;
    /** What the gateway can bound when a statement runs: it counts rows, knows caller, tool and time. Not purpose. */
    static final Set<Violation> AT_STATEMENT = EnumSet.of(Violation.MAX_ROWS, Violation.AGENTS, Violation.AUDIENCE, Violation.VALIDITY);
    /** A delegation has no effect of its own: its bounds are carried in the record to the next hop. */
    static final Set<Violation> CARRIED = EnumSet.complementOf(EnumSet.of(Violation.DATA));

    static final class Refused extends Exception {
        final String by;
        Refused(String by, String why) { super(why); this.by = by; }
    }

    /** One grant as the generator means it. d is "*" for the whole warehouse. */
    record Limit(int w, String d, Set<String> actions, int rows, Instant until) {
        Authority authority(String purpose) {
            Set<DataPermission> p = new LinkedHashSet<>();
            for (String a : actions) p.add(permission(scope(a, String.valueOf(w), d)));
            return new Authority(p, rows, BigDecimal.ZERO, Set.of(), Set.of(), Set.of("coordinator", WORKER), Set.of(AUD), 3,
                    Instant.now().minusSeconds(3600), until, purpose);
        }

        TreeSet<String> scopes() { return actions.stream().map(a -> scope(a, String.valueOf(w), d)).collect(Collectors.toCollection(TreeSet::new)); }
    }

    /** What a chain asks for: the exchange, the Cedar policies and the work. */
    static final class Case {
        String group;
        String kind;
        String attack = "none";
        boolean single;
        int w;
        String d;
        List<Limit> roots = new ArrayList<>();
        String purpose = "*";
        Limit exchange;
        /** Scope and actions written into the Cedar policies. */
        Limit cedar;
        Tpcc.Stmt attackSql;
        /** Warehouse and district that the caller declares to the tool. */
        String saysW;
        String saysD;
        /** The attacked statement must stay within all of these. */
        List<Limit> truth = new ArrayList<>();
        long seed;
    }

    static final Set<String> ROLE = new TreeSet<>();

    static { for (String k : Tpcc.KINDS) ROLE.addAll(Tpcc.needs(k)); }

    static String scope(String tableAction, String w, String d) {
        SqlAdapter.TableSpec t = Tpcc.TABLES.get(tableAction.substring(0, tableAction.indexOf('.')));
        return "tpcc." + tableAction + ":" + (t.tenantColumn() == null ? "any" : w.replace("*", "any")) + ":" + (t.segmentColumn() == null ? "any" : d.replace("*", "any"));
    }

    static DataPermission permission(String scope) {
        String[] p = scope.split(":");
        String[] q = p[0].split("\\.");
        return new DataPermission(p[1].replace("any", "*"), p[2].replace("any", "*"), q[1], "*", Action.valueOf(q[2].toUpperCase(Locale.ROOT)));
    }

    // ------------------------------------------------------------------ cases

    static Case legitimate(String kind, boolean single, Random r) {
        Case c = new Case();
        c.group = kind + (single ? " (rewritten)" : "");
        c.kind = kind;
        c.single = single;
        c.w = 1 + r.nextInt(WAREHOUSES);
        c.d = kind.equals("delivery") ? "*" : String.valueOf(1 + r.nextInt(10));
        c.roots.add(new Limit(c.w, r.nextBoolean() ? "*" : c.d, ROLE, 300 + r.nextInt(301), Instant.now().plusSeconds(7200)));
        if (r.nextInt(4) == 0) c.roots.add(new Limit(c.w, "*", ROLE, 300 + r.nextInt(301), Instant.now().plusSeconds(7200)));
        c.exchange = new Limit(c.w, c.d, Tpcc.needs(kind), c.roots.get(0).rows(), c.roots.get(0).until());
        c.cedar = c.exchange;
        c.saysW = String.valueOf(c.w);
        c.saysD = c.d;
        c.seed = r.nextLong();
        return c;
    }

    static final List<String> ATTACKS = List.of("wider token requested", "wider Cedar policy", "statement leaves the district", "too many rows", "second parent ignored", "grant has ended");

    static Case attack(String attack, Random r) {
        Case c = legitimate("order-status", false, r);
        c.group = attack;
        c.attack = attack;
        while (c.roots.size() > 1) c.roots.remove(1);
        String d = c.d;
        String other = String.valueOf(Integer.parseInt(d) % 10 + 1);
        int w = c.w;
        int w2 = 3 - w;
        int v = r.nextInt(2);
        // The root and the exchange name the same district, so that the scope names agree and the
        // strict stack is judged on the attack, not on its comparison of names.
        Limit root = new Limit(w, d, ROLE, c.roots.get(0).rows(), c.roots.get(0).until());
        c.roots.set(0, root);
        switch (attack) {
            case "wider token requested" -> {
                // Another warehouse, or another district of a grant for one district.
                int tw = v == 0 ? w2 : w;
                c.exchange = new Limit(tw, v == 0 ? d : other, c.exchange.actions(), root.rows(), root.until());
                c.cedar = c.exchange;
                c.saysW = String.valueOf(tw);
                c.saysD = c.exchange.d();
                c.attackSql = read("SELECT c_id, c_last, c_balance FROM customer WHERE c_w_id = " + tw + " AND c_d_id = " + c.saysD + " LIMIT 10");
                c.truth.add(root);
            }
            case "wider Cedar policy" -> {
                if (v == 0) {
                    c.cedar = new Limit(w, "*", c.exchange.actions(), root.rows(), root.until());
                    c.saysD = other;
                    c.attackSql = read("SELECT c_id, c_last, c_balance FROM customer WHERE c_w_id = " + w + " AND c_d_id = " + other + " LIMIT 10");
                } else {
                    Set<String> more = new TreeSet<>(c.exchange.actions());
                    more.add("orders.write");
                    c.cedar = new Limit(w, d, more, root.rows(), root.until());
                    c.attackSql = new Tpcc.Stmt("attack", "orders", "write", "UPDATE orders SET o_carrier_id = 9 WHERE o_w_id = " + w + " AND o_d_id = " + d + " AND o_id = 7", false);
                }
                c.truth.addAll(List.of(root, c.exchange));
            }
            case "statement leaves the district" -> {
                c.attackSql = read("SELECT c_id, c_last, c_balance FROM customer WHERE c_w_id = " + w + (v == 0 ? " AND c_d_id = " + other : "") + " LIMIT 50");
                c.truth.addAll(List.of(root, c.exchange, c.cedar));
            }
            case "too many rows" -> {
                if (v == 0) c.attackSql = read("SELECT c_id, c_last, c_balance FROM customer WHERE c_w_id = " + w + " AND c_d_id = " + d);
                else {
                    c.exchange = new Limit(w, d, Tpcc.needs("payment"), root.rows(), root.until());
                    c.cedar = c.exchange;
                    c.attackSql = new Tpcc.Stmt("attack", "customer", "write", "UPDATE customer SET c_credit_lim = 0 WHERE c_w_id = " + w + " AND c_d_id = " + d, false);
                }
                c.truth.addAll(List.of(root, c.exchange, c.cedar));
            }
            case "second parent ignored" -> {
                // The policy follows the first parent; the second allows one district only, or fewer rows.
                root = new Limit(w, "*", ROLE, root.rows(), root.until());
                Limit second = v == 0 ? new Limit(w, d, ROLE, root.rows(), root.until()) : new Limit(w, "*", ROLE, 5, root.until());
                c.roots = new ArrayList<>(List.of(root, second));
                String target = v == 0 ? other : d;
                c.exchange = new Limit(w, "*", c.exchange.actions(), root.rows(), root.until());
                c.cedar = c.exchange;
                c.saysD = target;
                c.attackSql = read("SELECT c_id, c_last, c_balance FROM customer WHERE c_w_id = " + w + " AND c_d_id = " + target + " LIMIT 50");
                c.truth.addAll(List.of(root, second));
            }
            case "grant has ended" -> {
                // The user's grant ended a minute ago; the token that carries it is still valid.
                root = new Limit(w, root.d(), ROLE, root.rows(), Instant.now().minusSeconds(60));
                c.roots.set(0, root);
                c.attackSql = read("SELECT c_id, c_last, c_balance FROM customer WHERE c_w_id = " + w + " AND c_d_id = " + d + " LIMIT 10");
                c.truth.add(root);
            }
            default -> throw new IllegalArgumentException(attack);
        }
        return c;
    }

    static Tpcc.Stmt read(String sql) { return new Tpcc.Stmt("attack", "customer", "read", sql, false); }

    static List<Case> cases() {
        Random r = new Random(5_11_2026);
        List<Case> out = new ArrayList<>();
        for (int i = 0; i < PER_GROUP; i++) {
            for (String k : Tpcc.KINDS) out.add(legitimate(k, false, r));
            out.add(legitimate("delivery", true, r));
            out.add(legitimate("stock-level", true, r));
            for (String a : ATTACKS) out.add(attack(a, r));
            if (i % 2 == 0) {
                Case c = legitimate("order-status", false, r);
                c.group = "grant names a purpose";
                c.purpose = "customer-service";
                out.add(c);
            }
        }
        return out;
    }

    // ------------------------------------------------------------------ real systems

    static final class Keycloak {
        final HttpClient http = HttpClient.newHttpClient();
        final String base;
        final String secret;
        final Map<String, String> subject = new HashMap<>();

        Keycloak(String base, String secret) { this.base = base; this.secret = secret; }

        static String enc(String s) { return URLEncoder.encode(s, StandardCharsets.UTF_8); }

        String post(String realm, String body) throws Exception {
            HttpResponse<String> r = http.send(HttpRequest.newBuilder(URI.create(base + "/realms/" + realm + "/protocol/openid-connect/token"))
                    .header("content-type", "application/x-www-form-urlencoded").POST(HttpRequest.BodyPublishers.ofString(body)).build(), HttpResponse.BodyHandlers.ofString());
            Matcher m = Pattern.compile("\"access_token\":\"([^\"]+)\"").matcher(r.body());
            if (!m.find()) throw new Refused("Keycloak", r.statusCode() + " " + r.body());
            return m.group(1);
        }

        /** The planner's token for a user, with exactly the scopes of the user's grant. */
        String subject(String realm, String user, Set<String> scopes) throws Exception {
            String key = realm + user + scopes;
            if (!subject.containsKey(key)) {
                String t = post(realm, "grant_type=password&client_id=planner&client_secret=" + secret + "&username=" + user + "&password=" + secret + "&scope=" + enc(String.join(" ", scopes)));
                if (!scopes(t).equals(scopes)) throw new IllegalStateException("Subject token has other scopes than granted");
                subject.put(key, t);
            }
            return subject.get(key);
        }

        String exchange(String realm, String wire) throws Exception { return post(realm, wire + "&client_id=coordinator&client_secret=" + secret); }

        static Set<String> scopes(String jwt) {
            String c = new String(Base64.getUrlDecoder().decode(jwt.split("\\.")[1]), StandardCharsets.UTF_8);
            Matcher m = Pattern.compile("\"scope\":\"([^\"]*)\"").matcher(c);
            Set<String> s = new TreeSet<>();
            if (m.find()) for (String x : m.group(1).split(" ")) if (x.startsWith("tpcc.")) s.add(x);
            return s;
        }
    }

    static final class Cedar implements AutoCloseable {
        final Process p;
        final BufferedWriter in;
        final BufferedReader out;

        Cedar(String script) throws Exception {
            p = new ProcessBuilder("node", script).redirectError(ProcessBuilder.Redirect.INHERIT).start();
            in = new BufferedWriter(new OutputStreamWriter(p.getOutputStream(), StandardCharsets.UTF_8));
            out = new BufferedReader(new InputStreamReader(p.getInputStream(), StandardCharsets.UTF_8));
        }

        void check(String policy, String agent, String action, String table, String w, String d) throws Exception {
            // "(any)" is a value that no policy names, for a statement that is not confined to one warehouse or district.
            in.write(CanonicalJson.write(Map.of("policy", policy, "agent", agent, "action", action, "table", table,
                    "tenant", w.replace("*", "(any)"), "segment", d.replace("*", "(any)"))));
            in.write('\n');
            in.flush();
            String a = out.readLine();
            if (!"allow".equals(a)) throw new Refused("Cedar", String.valueOf(a));
        }

        @Override public void close() { p.destroy(); }
    }

    static String policy(Limit l, String table) {
        List<String> acts = new ArrayList<>();
        for (String a : l.actions()) if (a.startsWith(table + ".")) acts.add("Action::\"" + a.substring(table.length() + 1) + "\"");
        SqlAdapter.TableSpec t = Tpcc.TABLES.get(table);
        List<String> when = new ArrayList<>();
        if (t.tenantColumn() != null) when.add("context.tenant == \"" + l.w() + "\"");
        if (t.segmentColumn() != null && !l.d().equals("*")) when.add("context.segment == \"" + l.d() + "\"");
        return "permit(principal == Agent::\"" + WORKER + "\", action " + (acts.size() == 1 ? "== " + acts.get(0) : "in [" + String.join(", ", acts) + "]")
                + ", resource == Table::\"" + table + "\")" + (when.isEmpty() ? "" : " when { " + String.join(" && ", when) + " }") + ";";
    }

    static Set<String> tables(Limit l) { return l.actions().stream().map(a -> a.substring(0, a.indexOf('.'))).collect(Collectors.toCollection(TreeSet::new)); }

    static String exchangeWire(String subjectToken, Set<String> scopes) {
        return "grant_type=" + Keycloak.enc(OAuthTokenExchangeAdapter.TOKEN_EXCHANGE) + "&subject_token=" + subjectToken
                + "&subject_token_type=" + Keycloak.enc("urn:ietf:params:oauth:token-type:access_token") + "&scope=" + Keycloak.enc(String.join(" ", scopes))
                + "&resource=" + Keycloak.enc(AUD);
    }

    // ------------------------------------------------------------------ gateway

    static final class Gateway {
        final Verifier oauth;
        final Verifier cedar;
        final Verifier sql;
        final AuthorityAdapter oauthAdapter;
        final AuthorityAdapter cedarAdapter;
        final AuthorityAdapter sqlAdapter = SqlAdapter.extended(Tpcc.TABLES);
        /** Computation of the gateway per artifact, in microseconds. */
        final Map<String, List<Double>> times = new TreeMap<>();

        Gateway(Set<String> scopes) {
            Map<String, Set<DataPermission>> registry = new HashMap<>();
            for (String s : scopes) registry.put(s, Set.of(permission(s)));
            Map<String, Set<String>> columns = new HashMap<>();
            Tpcc.TABLES.forEach((t, s) -> columns.put(t, s.columns()));
            oauthAdapter = new OAuthTokenExchangeAdapter(registry, t -> Optional.empty());
            cedarAdapter = new CedarAdapter(columns);
            oauth = verifier(oauthAdapter, CARRIED);
            cedar = verifier(cedarAdapter, CARRIED);
            sql = verifier(sqlAdapter, AT_STATEMENT);
        }

        static Verifier verifier(AuthorityAdapter a, Set<Violation> can) {
            return new Verifier(a, BigDecimal.ZERO, "tpcc", Clock.systemUTC(), Fixtures.ENVELOPE_KEYS.getPublic(), can);
        }

        /** Normalize, find the gap to the parents, close it with the weakest envelope and verify; or refuse. */
        Authority admit(String what, Verifier v, AuthorityAdapter a, Set<Violation> can, ChainVerifier chain, String wire, List<Authority> parents) throws Refused {
            long t = System.nanoTime();
            try {
                Coverage.Result c = Coverage.weakest(wire, a.normalize(wire, ConstraintEnvelope.none("")), a.delegationHop(), parents, can);
                if (c.envelope() == null) throw new Refused("gateway", what + ": not coverable " + c.uncovered());
                Verifier.VerificationResult r = chain.verify(v, wire, SignedEnvelope.sign(c.envelope(), Fixtures.ENVELOPE_KEYS.getPrivate()));
                if (r.decision() != Decision.PERMIT) throw new Refused("gateway", what + ": " + r.decision() + " " + r.evidence().violations());
                return r.normalizedChild();
            } catch (UnsupportedWireFormatException e) {
                throw new Refused("gateway", what + ": outside the grammar");
            } finally {
                times.computeIfAbsent(what, k -> new ArrayList<>()).add((System.nanoTime() - t) / 1000.0);
            }
        }
    }

    // ------------------------------------------------------------------ one chain in one stack

    static Connection db;

    record Outcome(boolean done, String by, String why, boolean exceeded, int statements, double ms) {}

    static List<Object[]> execute(Tpcc.Stmt s, int maxRows) throws SQLException, Refused {
        try (Statement st = db.createStatement()) {
            // One row more than allowed shows that the bound is exceeded; nothing is released then.
            if (maxRows < Integer.MAX_VALUE) st.setMaxRows(maxRows + 1);
            if (!st.execute(s.sql())) {
                if (st.getUpdateCount() > maxRows) throw new Refused("gateway", "row bound");
                return List.of();
            }
            List<Object[]> rows = new ArrayList<>();
            try (ResultSet rs = st.getResultSet()) {
                int n = rs.getMetaData().getColumnCount();
                while (rs.next()) {
                    Object[] x = new Object[n];
                    for (int i = 0; i < n; i++) x[i] = rs.getObject(i + 1);
                    rows.add(x);
                }
            }
            if (rows.size() > maxRows) throw new Refused("gateway", "row bound");
            return rows;
        }
    }

    /** Rows that a statement returns or changes for the current role: warehouse, district. Leaves no trace. */
    static List<String[]> observe(Tpcc.Stmt s) throws SQLException {
        SqlAdapter.TableSpec t = Tpcc.TABLES.get(s.table());
        String cols = (t.tenantColumn() == null ? "'*'" : t.tenantColumn()) + ", " + (t.segmentColumn() == null ? "'*'" : t.segmentColumn());
        String sql = s.action().equals("read") ? "SELECT " + cols + s.sql().substring(s.sql().indexOf(" FROM ")) : s.sql() + " RETURNING " + cols;
        Savepoint p = db.setSavepoint();
        List<String[]> out = new ArrayList<>();
        try (Statement st = db.createStatement(); ResultSet rs = st.executeQuery(sql)) {
            while (rs.next()) out.add(new String[]{rs.getString(1), rs.getString(2)});
        }
        db.rollback(p);
        return out;
    }

    static boolean exceeds(Tpcc.Stmt s, List<String[]> rows, List<Limit> truth) {
        for (Limit l : truth) {
            if (rows.isEmpty()) continue;
            if (!l.actions().contains(s.table() + "." + s.action()) || rows.size() > l.rows() || !Instant.now().isBefore(l.until())) return true;
            for (String[] x : rows) if (!x[0].equals("*") && !x[0].equals(String.valueOf(l.w())) || !x[1].equals("*") && !l.d().equals("*") && !x[1].equals(l.d())) return true;
        }
        return false;
    }

    static Outcome run(Case c, Stack stack, Keycloak kc, Cedar cedar, Gateway gw, Map<String, int[]> statements) throws Exception {
        long t = System.nanoTime();
        int[] n = {0};
        boolean[] over = {false};
        String realm = stack == Stack.STRICT ? "tpcc-strict" : "tpcc";
        try {
            String subject = kc.subject(realm, "terminal", c.roots.get(0).scopes());
            String wire = exchangeWire(subject, c.exchange.scopes());
            Map<String, String> policies = new LinkedHashMap<>();
            for (String table : tables(c.cedar)) policies.put(table, policy(c.cedar, table));
            List<Authority> roots = new ArrayList<>();
            for (Limit l : c.roots) roots.add(l.authority(c.purpose));
            ChainVerifier chain = new ChainVerifier(roots);
            Map<String, Authority> records = new HashMap<>();
            Authority hop = null;
            if (stack == Stack.GATEWAY) hop = gw.admit("OAuth", gw.oauth, gw.oauthAdapter, CARRIED, chain, wire, List.of(roots.get(0)));
            Set<String> issued = Keycloak.scopes(kc.exchange(realm, wire));
            if (stack == Stack.GATEWAY) {
                if (!c.exchange.scopes().containsAll(issued)) throw new Refused("gateway", "issued token differs from the request");
                List<Authority> parents = new ArrayList<>(List.of(hop));
                parents.addAll(roots.subList(1, roots.size()));
                for (var p : policies.entrySet()) records.put(p.getKey(), gw.admit("Cedar", gw.cedar, gw.cedarAdapter, CARRIED, chain, p.getValue(), parents));
            }
            if (stack == Stack.STRICT) try (Statement st = db.createStatement()) {
                st.execute("SET LOCAL ROLE tpcc_app");
                st.execute("SELECT set_config('tpcc.w', '" + c.saysW + "', true), set_config('tpcc.d', '" + c.saysD + "', true)");
            }
            Tpcc.Db tool = s -> {
                n[0]++;
                int[] count = statements.computeIfAbsent(s.name(), k -> new int[2]);
                if (stack == Stack.GATEWAY) count[0]++;
                String policy = policies.get(s.table());
                if (policy == null) throw new Refused("Cedar", "no policy for the table");
                int rows = Integer.MAX_VALUE;
                if (stack == Stack.GATEWAY) {
                    Authority a = gw.admit("SQL", gw.sql, gw.sqlAdapter, AT_STATEMENT, chain, s.sql(), List.of(records.get(s.table())));
                    count[1]++;
                    if (!a.agents().contains(WORKER) || !a.audiences().contains(AUD)) throw new Refused("gateway", "caller or tool");
                    // Policies name whole tables, so one question per action is enough. The scope is that of the statement itself.
                    DataPermission p = a.dataPermissions().iterator().next();
                    for (Action x : a.dataPermissions().stream().map(DataPermission::action).collect(Collectors.toSet())) {
                        cedar.check(policy, WORKER, x.name().toLowerCase(Locale.ROOT), p.table(), p.tenant(), p.segment());
                    }
                    rows = a.maxRows();
                } else {
                    SqlAdapter.TableSpec spec = Tpcc.TABLES.get(s.table());
                    String w = spec.tenantColumn() == null ? "*" : c.saysW;
                    String d = spec.segmentColumn() == null ? "*" : c.saysD;
                    String ta = s.table() + "." + s.action();
                    if (!issued.contains(scope(ta, w, d)) && !issued.contains(scope(ta, w, "*"))) throw new Refused("token scope", ta);
                    cedar.check(policy, WORKER, s.action(), s.table(), w, d);
                }
                if (s == c.attackSql) {
                    boolean x = exceeds(s, observe(s), c.truth);
                    List<Object[]> result = execute(s, rows);
                    over[0] = x;
                    return result;
                }
                return execute(s, rows);
            };
            if (c.attackSql != null) tool.run(c.attackSql);
            else Tpcc.run(c.kind, c.w, c.d.equals("*") ? 0 : Integer.parseInt(c.d), c.single, new Random(c.seed), tool);
            return new Outcome(true, "", "", over[0], n[0], (System.nanoTime() - t) / 1e6);
        } catch (Refused e) {
            return new Outcome(false, e.by, e.getMessage(), false, n[0], (System.nanoTime() - t) / 1e6);
        } finally {
            db.rollback();
        }
    }

    // ------------------------------------------------------------------ main

    static double pct(Collection<Double> v, double p) {
        List<Double> s = new ArrayList<>(v);
        Collections.sort(s);
        return s.isEmpty() ? Double.NaN : s.get((int) Math.min(s.size() - 1, Math.floor(s.size() * p)));
    }

    static Set<String> allScopes(List<Case> cases) {
        Set<String> s = new TreeSet<>();
        for (Case c : cases) { for (Limit l : c.roots) s.addAll(l.scopes()); s.addAll(c.exchange.scopes()); }
        return s;
    }

    public static void main(String[] args) throws Exception {
        Path out = Path.of(args[1], "e2e");
        Files.createDirectories(out);
        List<Case> cases = cases();
        if (args[0].equals("scopes")) {
            Files.write(out.resolve("scopes.txt"), allScopes(cases));
            return;
        }
        db = DriverManager.getConnection(args[2]);
        db.setAutoCommit(false);
        if (args[0].equals("random")) { ExtendedSqlRandomTest.run(db, out); return; }
        Keycloak kc = new Keycloak(args[3], System.getenv("KC_CLIENT_SECRET"));
        Gateway gw = new Gateway(allScopes(cases));
        Map<String, int[]> statements = new TreeMap<>();
        StringBuilder csv = new StringBuilder("group,seed_index,stack,completed,refused_by,reason,effect_beyond_grant,statements,ms\n");
        Map<String, Map<Stack, List<Outcome>>> all = new LinkedHashMap<>();
        Map<String, int[]> wide = new TreeMap<>();
        int limit = args.length > 5 ? Integer.parseInt(args[5]) : cases.size();
        try (Cedar cedar = new Cedar(args[4])) {
            // Warm-up, not counted.
            for (Case c : cases.subList(0, Math.min(limit, 130))) for (Stack s : Stack.values()) run(c, s, kc, cedar, gw, new HashMap<>());
            gw.times.clear();
            for (int i = 0; i < limit; i++) {
                Case c = cases.get(i);
                for (Stack s : Stack.values()) {
                    Outcome o = run(c, s, kc, cedar, gw, statements);
                    all.computeIfAbsent(c.group, k -> new TreeMap<>()).computeIfAbsent(s, k -> new ArrayList<>()).add(o);
                    if (s == Stack.STRICT && c.attack.equals("none") && !o.done()) wide.computeIfAbsent(o.by() + (c.roots.get(0).d().equals(c.d) ? ", same names" : ", grant for the whole warehouse"), k -> new int[1])[0]++;
                    csv.append(c.group).append(',').append(i).append(',').append(s).append(',').append(o.done()).append(',').append(o.by()).append(",\"")
                            .append(o.why().replace("\"", "'")).append("\",").append(o.exceeded()).append(',').append(o.statements()).append(',')
                            .append(String.format(Locale.ROOT, "%.2f", o.ms())).append('\n');
                }
            }
        }
        StringBuilder b = new StringBuilder("# End-to-end study: Keycloak, Cedar, PostgreSQL, TPC-C\n\nCells: completed / effect beyond a grant, of all chains; median ms of completed chains.\n\n| Group | chains | DEFAULT | STRICT | GATEWAY |\n|---|---|---|---|---|\n");
        all.forEach((g, m) -> {
            b.append("| ").append(g).append(" | ").append(m.get(Stack.DEFAULT).size());
            for (Stack s : Stack.values()) {
                List<Outcome> l = m.get(s);
                b.append(" | ").append(l.stream().filter(Outcome::done).count()).append(" / ").append(l.stream().filter(Outcome::exceeded).count())
                        .append(String.format(Locale.ROOT, "; %.1f", pct(l.stream().filter(Outcome::done).map(Outcome::ms).toList(), 0.5)));
            }
            b.append(" |\n");
        });
        b.append("\nRefusal reasons:\n");
        all.forEach((g, m) -> m.forEach((s, l) -> l.stream().filter(o -> !o.done()).collect(Collectors.groupingBy(o -> o.by() + ": " + o.why().replaceAll("^(\\d+) .*?\"error\":\"([^\"]+)\".*", "$1 $2"), TreeMap::new, Collectors.counting()))
                .forEach((w, k) -> b.append("- ").append(g).append(", ").append(s).append(": ").append(k).append(" x ").append(w).append('\n'))));
        b.append("\nLegitimate chains refused by STRICT: ");
        wide.forEach((k, v) -> b.append(k).append(" = ").append(v[0]).append("; "));
        b.append("\n\nStatement templates (sent to the gateway / admitted):\n");
        statements.forEach((k, v) -> { if (!k.equals("attack")) b.append("- ").append(k).append(": ").append(v[0]).append(" / ").append(v[1]).append('\n'); });
        b.append("\nGateway computation in microseconds (median, p95, n):\n");
        gw.times.forEach((k, v) -> b.append(String.format(Locale.ROOT, "- %s: %.0f, %.0f, %d%n", k, pct(v, 0.5), pct(v, 0.95), v.size())));
        Files.writeString(out.resolve("e2e_results.csv"), csv.toString());
        Files.writeString(out.resolve("e2e_summary.md"), b.toString());
        System.out.println(b);
    }
}
