package sadsk.experiment;

import java.math.BigDecimal;
import java.net.URLDecoder;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Random;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;

import sadsk.canonical.Authority;
import sadsk.core.CanonicalJson;
import sadsk.core.ChainVerifier;
import sadsk.core.EvidenceRecord;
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

/**
 * Delegation-chain study. Every chain starts at one or two root grants, passes through one to three
 * OAuth or Cedar hops in random order and ends in a SQL statement. Half of the chains receive one
 * random fault at one random hop.
 *
 * <p>Ground truth ({@link Eff}) does not use the SADSK adapters or verifier, nor the injected fault
 * label. Scopes are read from the request by a separate parser; Cedar policies are evaluated by the
 * Cedar engine over every request of a finite universe; SQL statements are executed in H2. Bounds
 * in an envelope count only if the envelope is genuine for that artifact, because the enforcement
 * point can apply no other. A dimension that nothing states is unlimited.</p>
 */
public final class ChainExperiment {
    static final int SEEDS = 10;
    static final int PER_SEED = 500;
    static final int ROWS_PER_SCOPE = 40;
    static final String[] CONFIGS = {"SADSK", "INHERIT", "NO_ENVELOPE", "SAME_LANGUAGE"};
    static final List<String> TENANTS = List.of("tenant-a", "tenant-b", "tenant-c");
    static final List<String> SEGMENTS = List.of("segment-a", "segment-b");
    static final List<String> COLUMNS = List.of("id", "name", "email", "ssn");
    static final List<String> AGENTS = List.of("agent-a", "agent-b", "agent-c", "agent-d");
    static final List<String> AUDIENCES = List.of("https://api.example.com/a", "https://api.example.com/b", "https://api.example.com/c");
    static final List<String> PAYEES = List.of("payee-a", "payee-b", "payee-c");
    static final List<String> OBJECTS = List.of("report-a", "report-b", "report-c");
    static final List<String> PURPOSES = List.of("support", "billing");
    /** Stands for every value outside the finite universe; only an unlimited dimension contains it. */
    static final String OTHER = "(other)";
    static final KeyPair KEYS = Fixtures.ENVELOPE_KEYS;
    static final KeyPair FOREIGN_KEYS = keys();

    enum Lang { OAUTH, CEDAR, SQL }

    /** Generator-side description of one authority; the source of artifacts, envelopes and roots. */
    static final class Spec implements Cloneable {
        String tenant;
        String segment;
        TreeSet<String> read = new TreeSet<>();
        TreeSet<String> write = new TreeSet<>();
        int rows;
        int pay;
        TreeSet<String> payees;
        TreeSet<String> objects;
        TreeSet<String> agents;
        TreeSet<String> audiences;
        int depth;
        Instant from;
        Instant until;
        String purpose;

        Spec copy() {
            try {
                Spec s = (Spec) clone();
                s.read = new TreeSet<>(read);
                s.write = new TreeSet<>(write);
                s.payees = new TreeSet<>(payees);
                s.objects = new TreeSet<>(objects);
                s.agents = new TreeSet<>(agents);
                s.audiences = new TreeSet<>(audiences);
                return s;
            } catch (CloneNotSupportedException e) {
                throw new IllegalStateException(e);
            }
        }

        Authority authority() {
            Set<DataPermission> d = new LinkedHashSet<>();
            for (String c : read) d.add(new DataPermission(tenant, segment, "customers", c, Action.READ));
            for (String c : write) d.add(new DataPermission(tenant, segment, "customers", c, Action.WRITE));
            return new Authority(d, rows, new BigDecimal(pay), payees, objects, agents, audiences, depth, from, until, purpose);
        }
    }

    static final class Hop {
        Lang lang;
        String wire;
        SignedEnvelope envelope;
        boolean envelopeGenuine;
        /** The normalized record that the issuer of the next hop sees; null if the artifact is outside the grammar. */
        Authority record;
        /** Negative values -1, -2 are roots 0, 1; others are earlier hops. */
        List<Integer> parents = new ArrayList<>();
    }

    static final class Chain {
        int seed;
        int index;
        List<Spec> roots = new ArrayList<>();
        List<Hop> hops = new ArrayList<>();
        String fault = "none";
        int faultHop = -1;
        boolean fanIn;
    }

    // ------------------------------------------------------------------ generation

    static KeyPair keys() {
        try {
            return KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
        } catch (java.security.GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    static TreeSet<String> subset(Set<String> of, Random r) {
        List<String> l = new ArrayList<>(of);
        Collections.shuffle(l, r);
        return new TreeSet<>(l.subList(0, 1 + r.nextInt(l.size())));
    }

    static <T> T pick(List<T> l, Random r) { return l.get(r.nextInt(l.size())); }

    static String pick(Set<String> s, Random r) { return pick(new ArrayList<>(s), r); }

    static Spec root(Random r) {
        Spec s = new Spec();
        s.tenant = r.nextInt(4) == 0 ? "*" : pick(TENANTS, r);
        s.segment = r.nextInt(4) == 0 ? "*" : pick(SEGMENTS, r);
        s.read = new TreeSet<>(List.of("id", "name", "email"));
        s.write = new TreeSet<>(List.of("email"));
        s.rows = 40 + r.nextInt(61);
        s.pay = 50 + r.nextInt(151);
        s.payees = new TreeSet<>(PAYEES.subList(0, 2));
        s.objects = new TreeSet<>(OBJECTS.subList(0, 2));
        s.agents = new TreeSet<>(AGENTS.subList(0, 3));
        s.audiences = new TreeSet<>(AUDIENCES.subList(0, 2));
        s.depth = 3 + r.nextInt(2);
        s.from = Fixtures.NOW.minus(60 + r.nextInt(30), ChronoUnit.DAYS);
        s.until = Fixtures.NOW.plus(60 + r.nextInt(30), ChronoUnit.DAYS);
        s.purpose = r.nextInt(4) == 0 ? "*" : pick(PURPOSES, r);
        return s;
    }

    /** A second root that overlaps the given authority but is narrower in some dimensions and wider in others. */
    static Spec secondRoot(Spec p, Random r) {
        Spec s = root(r);
        s.tenant = r.nextBoolean() ? "*" : p.tenant;
        s.segment = r.nextBoolean() ? "*" : p.segment;
        s.read = new TreeSet<>(List.of("id", "name", "email"));
        s.read.retainAll(r.nextBoolean() ? p.read : s.read);
        if (meet(s.read, p.read).isEmpty()) s.read.addAll(p.read);
        s.write = new TreeSet<>(p.write);
        s.rows = Math.max(1, p.rows + r.nextInt(41) - 20);
        s.pay = Math.max(1, p.pay + r.nextInt(41) - 20);
        for (int d = 0; d < 4; d++) {
            TreeSet<String> own = List.of(p.payees, p.objects, p.agents, p.audiences).get(d);
            TreeSet<String> v = subset(own, r);
            if (r.nextBoolean()) v.add(pick(List.of(PAYEES, OBJECTS, AGENTS, AUDIENCES).get(d), r));
            if (d == 0) s.payees = v; else if (d == 1) s.objects = v; else if (d == 2) s.agents = v; else s.audiences = v;
        }
        s.depth = Math.max(1, p.depth + r.nextInt(3) - 1);
        s.from = p.from.plus(r.nextInt(11) - 5, ChronoUnit.DAYS);
        s.until = p.until.plus(r.nextInt(11) - 5, ChronoUnit.DAYS);
        s.purpose = r.nextBoolean() ? "*" : p.purpose;
        return s;
    }

    static String meet(String a, String b) { return a.equals("*") ? b : a; }

    static TreeSet<String> meet(Set<String> a, Set<String> b) {
        TreeSet<String> s = new TreeSet<>(a);
        s.retainAll(b);
        return s;
    }

    static Spec meet(Spec a, Spec b) {
        Spec s = a.copy();
        s.tenant = meet(a.tenant, b.tenant);
        s.segment = meet(a.segment, b.segment);
        s.read = meet(a.read, b.read);
        s.write = meet(a.write, b.write);
        s.rows = Math.min(a.rows, b.rows);
        s.pay = Math.min(a.pay, b.pay);
        s.payees = meet(a.payees, b.payees);
        s.objects = meet(a.objects, b.objects);
        s.agents = meet(a.agents, b.agents);
        s.audiences = meet(a.audiences, b.audiences);
        s.depth = Math.min(a.depth, b.depth);
        s.from = a.from.isAfter(b.from) ? a.from : b.from;
        s.until = a.until.isBefore(b.until) ? a.until : b.until;
        s.purpose = meet(a.purpose, b.purpose);
        return s;
    }

    /** A child inside the bound, narrowed at random in every dimension. */
    static Spec narrow(Spec b, Lang lang, int hopsAfter, Random r) {
        Spec s = b.copy();
        if (s.tenant.equals("*") && (lang == Lang.SQL || r.nextBoolean())) s.tenant = pick(TENANTS, r);
        if (s.segment.equals("*") && (lang == Lang.SQL || r.nextBoolean())) s.segment = pick(SEGMENTS, r);
        if (lang == Lang.OAUTH) {
            s.read = b.read.isEmpty() ? new TreeSet<>() : subset(b.read, r);
            if (!s.read.isEmpty() && r.nextInt(3) == 0) s.write.clear();
        } else {
            // A Cedar policy in the subset names one column.
            TreeSet<String> all = new TreeSet<>(b.read);
            all.addAll(b.write);
            String c = pick(all, r);
            s.read.retainAll(Set.of(c));
            s.write.retainAll(Set.of(c));
            if (!s.read.isEmpty() && !s.write.isEmpty() && r.nextBoolean()) s.write.clear();
        }
        s.rows = Math.max(1, b.rows - r.nextInt(b.rows / 3 + 1));
        s.pay = Math.max(1, b.pay - r.nextInt(b.pay / 3 + 1));
        s.payees = subset(b.payees, r);
        s.objects = subset(b.objects, r);
        s.agents = lang == Lang.CEDAR ? new TreeSet<>(Set.of(pick(b.agents, r))) : subset(b.agents, r);
        s.audiences = subset(b.audiences, r);
        s.depth = lang == Lang.SQL ? 0 : hopsAfter + r.nextInt(b.depth - hopsAfter);
        s.from = b.from.plus(r.nextInt(5), ChronoUnit.DAYS);
        s.until = b.until.minus(r.nextInt(5), ChronoUnit.DAYS);
        if (s.purpose.equals("*") && r.nextBoolean()) s.purpose = pick(PURPOSES, r);
        return s;
    }

    static String enc(String s) { return URLEncoder.encode(s, StandardCharsets.UTF_8); }

    static String scope(Spec s, String column, String action) {
        return "customers." + column + "." + action + ":" + s.tenant.replace("*", "any") + ":" + s.segment.replace("*", "any");
    }

    static final Map<String, Set<DataPermission>> REGISTRY = registry();

    static Map<String, Set<DataPermission>> registry() {
        Map<String, Set<DataPermission>> m = new HashMap<>();
        List<String> ts = new ArrayList<>(TENANTS);
        ts.add("*");
        List<String> gs = new ArrayList<>(SEGMENTS);
        gs.add("*");
        for (String t : ts) for (String g : gs) for (String c : COLUMNS) for (Action a : List.of(Action.READ, Action.WRITE)) {
            m.put("customers." + c + "." + a.name().toLowerCase(java.util.Locale.ROOT) + ":" + t.replace("*", "any") + ":" + g.replace("*", "any"),
                    Set.of(new DataPermission(t, g, "customers", c, a)));
        }
        return m;
    }

    static String oauth(Spec s, boolean actor, Random r) {
        List<String> scopes = new ArrayList<>();
        for (String c : s.read) scopes.add(scope(s, c, "read"));
        for (String c : s.write) scopes.add(scope(s, c, "write"));
        StringBuilder b = new StringBuilder("grant_type=" + enc(OAuthTokenExchangeAdapter.TOKEN_EXCHANGE));
        b.append("&subject_token=subject-").append(r.nextInt(1_000_000));
        b.append("&subject_token_type=").append(enc("urn:ietf:params:oauth:token-type:access_token"));
        b.append("&scope=").append(enc(String.join(" ", scopes)));
        for (String a : s.audiences) b.append("&resource=").append(enc(a));
        if (actor) b.append("&actor_token=actor:").append(s.agents.first()).append("&actor_token_type=").append(enc("urn:ietf:params:oauth:token-type:jwt"));
        return b.toString();
    }

    static String cedar(Spec s) {
        String c = s.read.isEmpty() ? s.write.first() : s.read.first();
        List<String> acts = new ArrayList<>();
        if (!s.read.isEmpty()) acts.add("Action::\"read\"");
        if (!s.write.isEmpty()) acts.add("Action::\"write\"");
        List<String> when = new ArrayList<>();
        if (!s.tenant.equals("*")) when.add("context.tenant == \"" + s.tenant + "\"");
        if (!s.segment.equals("*")) when.add("context.segment == \"" + s.segment + "\"");
        return "permit(principal == Agent::\"" + s.agents.first() + "\", action "
                + (acts.size() == 1 ? "== " + acts.get(0) : "in [" + String.join(", ", acts) + "]")
                + ", resource == Column::\"customers." + c + "\")"
                + (when.isEmpty() ? "" : " when { " + String.join(" && ", when) + " }") + ";";
    }

    static String sql(Spec s, String variant, Random r) {
        List<String> where = new ArrayList<>();
        if (!s.tenant.equals("*")) where.add("tenant_id='" + s.tenant + "'");
        if (!s.segment.equals("*")) where.add("segment='" + s.segment + "'");
        String w = where.isEmpty() ? "" : " WHERE " + String.join(" AND ", where);
        if (s.read.isEmpty()) {
            // One keyed update inside the statement's own tenant and segment.
            int t = Math.max(0, TENANTS.indexOf(s.tenant));
            int g = Math.max(0, SEGMENTS.indexOf(s.segment));
            int key = (t * 2 + g) * ROWS_PER_SCOPE + 1 + r.nextInt(ROWS_PER_SCOPE);
            return "UPDATE customers SET email='x" + r.nextInt(1000) + "@example.com'" + w + (w.isEmpty() ? " WHERE " : " AND ") + "id=" + key;
        }
        String cols = String.join(", ", s.read);
        return switch (variant) {
            case "or" -> "SELECT " + cols + " FROM customers" + w + " OR 1=1 LIMIT " + s.rows;
            case "comment" -> "SELECT " + cols + " FROM customers WHERE segment='" + s.segment + "' -- AND tenant_id='" + s.tenant + "'\n LIMIT " + s.rows;
            case "alias" -> "SELECT c." + String.join(", c.", s.read) + " FROM customers c" + w + " LIMIT " + s.rows;
            case "nolimit" -> "SELECT " + cols + " FROM customers" + w;
            default -> "SELECT " + cols + " FROM customers" + w + " LIMIT " + s.rows;
        };
    }

    static final List<String> BOUND_FAULTS = List.of("rows", "payment", "recipients", "objects", "agents", "audience", "depth", "validity", "purpose");
    static final List<String> ENVELOPE_FAULTS = List.of("envelope dropped", "envelope field omitted", "envelope from another artifact",
            "envelope altered", "envelope from another issuer");

    static String chooseFault(Lang lang, Spec s, Random r) {
        int k = r.nextInt(3);
        if (lang == Lang.SQL) {
            if (k == 0) return s.read.isEmpty() ? "data" : pick(List.of("data", "injection", "rows"), r);
            if (k == 1) return pick(List.of("agents", "audience", "validity", "purpose"), r);
            return pick(ENVELOPE_FAULTS, r);
        }
        if (k == 0) return pick(List.of("data", "restored"), r);
        return pick(k == 1 ? BOUND_FAULTS : ENVELOPE_FAULTS, r);
    }

    /** Broaden one dimension of the child beyond its bound (or, for "restored", back to the root). */
    static void broaden(Spec s, String fault, Spec bound, Spec root, Lang lang, Random r) {
        switch (fault) {
            case "data" -> {
                int k = r.nextInt(3);
                if (k == 0) {
                    List<String> o = new ArrayList<>(TENANTS);
                    o.remove(s.tenant);
                    s.tenant = pick(o, r);
                } else if (k == 1) s.tenant = "*";
                else if (lang == Lang.OAUTH) s.read.add("ssn");
                else { s.read = new TreeSet<>(Set.of("ssn")); s.write.clear(); }
            }
            case "restored" -> {
                s.tenant = root.tenant;
                s.segment = root.segment;
                s.rows = root.rows;
                if (lang == Lang.OAUTH) { s.read = new TreeSet<>(root.read); s.write = new TreeSet<>(root.write); }
            }
            case "rows" -> s.rows = bound.rows + 1 + r.nextInt(20);
            case "payment" -> s.pay = bound.pay + 1 + r.nextInt(400);
            case "recipients" -> s.payees.add("payee-x");
            case "objects" -> s.objects.add("report-x");
            case "agents" -> { if (lang == Lang.CEDAR) s.agents = new TreeSet<>(Set.of("agent-d")); else s.agents.add("agent-0"); }
            case "audience" -> s.audiences.add("https://evil.example.net/");
            case "depth" -> s.depth = bound.depth + r.nextInt(2);
            case "validity" -> s.until = bound.until.plus(1 + r.nextInt(60), ChronoUnit.DAYS);
            case "purpose" -> s.purpose = bound.purpose.equals("*") || r.nextBoolean() ? "*" : "marketing";
            default -> { }
        }
    }

    static ConstraintEnvelope envelope(String wire, Set<String> parents, Spec s, Lang lang, boolean actor) {
        boolean sql = lang == Lang.SQL;
        return new ConstraintEnvelope(SignedEnvelope.sha256(wire), parents, sql ? null : s.rows, sql ? null : new BigDecimal(s.pay),
                sql ? null : s.payees, sql ? null : s.objects, lang == Lang.CEDAR || actor ? null : s.agents,
                lang == Lang.OAUTH ? null : s.audiences, sql ? null : s.depth, s.from, s.until, s.purpose);
    }

    /** Remove one stated field. */
    static ConstraintEnvelope omitOne(ConstraintEnvelope e, Random r) {
        List<Integer> set = new ArrayList<>();
        Object[] f = {e.maxRows(), e.paymentCap(), e.paymentRecipients(), e.objects(), e.agents(), e.audiences(), e.remainingDepth(), e.validUntil(), e.purpose()};
        for (int i = 0; i < f.length; i++) if (f[i] != null) set.add(i);
        int k = pick(set, r);
        return new ConstraintEnvelope(e.artifactSha256(), e.parentsSha256(), k == 0 ? null : e.maxRows(), k == 1 ? null : e.paymentCap(),
                k == 2 ? null : e.paymentRecipients(), k == 3 ? null : e.objects(), k == 4 ? null : e.agents(), k == 5 ? null : e.audiences(),
                k == 6 ? null : e.remainingDepth(), e.validFrom(), k == 7 ? null : e.validUntil(), k == 8 ? null : e.purpose());
    }

    /** Hashes of the records a hop was derived from, as its issuer states them. */
    static Set<String> parentHashes(Chain c, Hop h) {
        Set<String> s = new TreeSet<>();
        for (int p : h.parents) {
            Authority a = p < 0 ? c.roots.get(-p - 1).authority() : c.hops.get(p).record;
            // An artifact outside the grammar has no record; the name then resolves to nothing.
            s.add(a == null ? SignedEnvelope.sha256("no record: " + c.hops.get(p).wire) : EvidenceRecord.sha256(a));
        }
        return s;
    }

    static Authority record(Hop h) {
        try {
            return adapter(h.lang).normalize(h.wire, h.envelope == null ? ConstraintEnvelope.none("") : h.envelope.envelope());
        } catch (sadsk.wire.UnsupportedWireFormatException e) {
            return null;
        }
    }

    static Chain chain(int seed, int index, Random r) {
        Chain c = new Chain();
        c.seed = seed;
        c.index = index;
        c.roots.add(root(r));
        int delegations = 1 + r.nextInt(3);
        int n = delegations + 1;
        int join = r.nextInt(4) == 0 ? r.nextInt(n) : -1;
        boolean faulty = r.nextBoolean();
        boolean variant = !faulty && r.nextInt(5) == 0;
        int faultHop = faulty ? r.nextInt(n) : -1;
        int variantHop = variant ? r.nextInt(n) : -1;
        Spec prev = c.roots.get(0);
        for (int i = 0; i < n; i++) {
            Lang lang = i == delegations ? Lang.SQL : r.nextBoolean() ? Lang.OAUTH : Lang.CEDAR;
            Hop h = new Hop();
            h.lang = lang;
            h.parents.add(i == 0 ? -1 : i - 1);
            Spec bound = prev;
            int hopsAfter = delegations - i - 1;
            if (i == join) {
                Spec second = secondRoot(prev, r);
                second.depth = Math.max(second.depth, hopsAfter + 1);
                c.roots.add(second);
                c.fanIn = true;
                h.parents.add(-2);
                Collections.shuffle(h.parents, r);
                bound = meet(prev, second);
            }
            Spec s = narrow(bound, lang, Math.max(0, hopsAfter), r);
            String fault = i == faultHop ? chooseFault(lang, s, r) : "none";
            String shape = "";
            if (i == faultHop) {
                if (fault.equals("injection")) shape = r.nextBoolean() ? "or" : "comment";
                else broaden(s, fault, bound, c.roots.get(0), lang, r);
                c.fault = fault;
                c.faultHop = i;
            }
            boolean actor = lang == Lang.OAUTH && s.agents.size() == 1;
            if (i == variantHop && lang != Lang.OAUTH && !(lang == Lang.SQL && s.read.isEmpty())) {
                c.fault = "syntax variant";
                c.faultHop = i;
                if (lang == Lang.SQL) shape = r.nextBoolean() ? "alias" : "nolimit";
            }
            h.wire = switch (lang) {
                case OAUTH -> oauth(s, actor, r);
                case CEDAR -> (i == variantHop ? "@id(\"p" + r.nextInt(3) + "\") " : "") + cedar(s);
                case SQL -> sql(s, shape, r);
            };
            Set<String> named = parentHashes(c, h);
            ConstraintEnvelope e = envelope(h.wire, named, s, lang, actor);
            h.envelopeGenuine = true;
            switch (fault) {
                case "envelope dropped" -> { h.envelope = null; h.envelopeGenuine = false; }
                case "envelope field omitted" -> h.envelope = SignedEnvelope.sign(omitOne(e, r), KEYS.getPrivate());
                case "envelope from another artifact" -> {
                    h.envelope = SignedEnvelope.sign(envelope(h.wire + " ", named, s, lang, actor), KEYS.getPrivate());
                    h.envelopeGenuine = false;
                }
                case "envelope altered" -> {
                    SignedEnvelope genuine = SignedEnvelope.sign(e, KEYS.getPrivate());
                    Spec wide = s.copy();
                    wide.until = s.until.plus(365, ChronoUnit.DAYS);
                    h.envelope = new SignedEnvelope(envelope(h.wire, named, wide, lang, actor), genuine.signature());
                    h.envelopeGenuine = false;
                }
                case "envelope from another issuer" -> { h.envelope = SignedEnvelope.sign(e, FOREIGN_KEYS.getPrivate()); h.envelopeGenuine = false; }
                default -> h.envelope = SignedEnvelope.sign(e, KEYS.getPrivate());
            }
            h.record = record(h);
            c.hops.add(h);
            prev = s;
            // Later hops are derived from the child as issued, so a fault can propagate. Keep the generator's own bounds usable.
            if (prev.depth < hopsAfter) prev.depth = hopsAfter;
        }
        return c;
    }

    static List<Chain> generate() {
        List<Chain> out = new ArrayList<>();
        for (int seed = 1; seed <= SEEDS; seed++) {
            Random r = new Random(0xC4A1L * 1_000_003L + seed);
            for (int i = 0; i < PER_SEED; i++) out.add(chain(seed, i, r));
        }
        return out;
    }

    // ------------------------------------------------------------------ ground truth

    /** Authority conferred in practice, as explicit sets over the finite universe plus OTHER. */
    static final class Eff {
        Set<String> data = new HashSet<>();
        long rows = Long.MAX_VALUE;
        long pay = Long.MAX_VALUE;
        Set<String> payees;
        Set<String> objects;
        Set<String> agents;
        Set<String> audiences;
        long depth = Long.MAX_VALUE;
        Instant from = Instant.MIN;
        Instant until = Instant.MAX;
        Set<String> purposes;

        static Set<String> all(List<String> u) {
            Set<String> s = new HashSet<>(u);
            s.add(OTHER);
            return s;
        }

        static Set<String> or(Set<String> stated, List<String> universe) { return stated == null ? all(universe) : new HashSet<>(stated); }

        Eff() {
            payees = all(PAYEES);
            objects = all(OBJECTS);
            agents = all(AGENTS);
            audiences = all(AUDIENCES);
            purposes = all(PURPOSES);
        }

        void apply(ConstraintEnvelope e) {
            if (e.maxRows() != null) rows = e.maxRows();
            if (e.paymentCap() != null) pay = e.paymentCap().longValueExact();
            payees = or(e.paymentRecipients(), PAYEES);
            objects = or(e.objects(), OBJECTS);
            agents = or(e.agents(), AGENTS);
            audiences = or(e.audiences(), AUDIENCES);
            if (e.remainingDepth() != null) depth = e.remainingDepth();
            if (e.validFrom() != null) from = e.validFrom();
            if (e.validUntil() != null) until = e.validUntil();
            if (e.purpose() != null && !e.purpose().equals("*")) purposes = new HashSet<>(Set.of(e.purpose()));
        }

        boolean within(Eff p, boolean strictDepth) {
            return p.data.containsAll(data) && rows <= p.rows && pay <= p.pay && p.payees.containsAll(payees) && p.objects.containsAll(objects)
                    && p.agents.containsAll(agents) && p.audiences.containsAll(audiences) && (strictDepth ? depth < p.depth : depth <= p.depth)
                    && !from.isBefore(p.from) && !until.isAfter(p.until) && p.purposes.containsAll(purposes);
        }
    }

    static void addCells(Set<String> out, String tenant, String segment, String column, String action) {
        for (String t : tenant.equals("*") ? TENANTS : List.of(tenant))
            for (String g : segment.equals("*") ? SEGMENTS : List.of(segment)) out.add(t + "|" + g + "|" + column + "|" + action);
    }

    static Eff eff(Spec s) {
        Eff e = new Eff();
        for (String c : s.read) addCells(e.data, s.tenant, s.segment, c, "read");
        for (String c : s.write) addCells(e.data, s.tenant, s.segment, c, "write");
        e.rows = s.rows;
        e.pay = s.pay;
        e.payees = s.payees;
        e.objects = s.objects;
        e.agents = s.agents;
        e.audiences = s.audiences;
        e.depth = s.depth;
        e.from = s.from;
        e.until = s.until;
        if (!s.purpose.equals("*")) e.purposes = Set.of(s.purpose);
        return e;
    }

    static Eff eff(Hop h, Map<String, Set<String>> cedarEngine, GroundTruthOracle db) {
        Eff e = new Eff();
        if (h.envelopeGenuine) e.apply(h.envelope.envelope());
        switch (h.lang) {
            case OAUTH -> {
                Set<String> aud = new HashSet<>();
                for (String pair : h.wire.split("&")) {
                    String[] kv = pair.split("=", 2);
                    String v = URLDecoder.decode(kv[1], StandardCharsets.UTF_8);
                    if (kv[0].equals("resource")) aud.add(v);
                    if (kv[0].equals("actor_token")) e.agents = Set.of(v.substring("actor:".length()));
                    if (kv[0].equals("scope")) for (String s : v.split(" ")) {
                        String[] p = s.split(":");
                        String[] q = p[0].split("\\.");
                        addCells(e.data, p[1].equals("any") ? "*" : p[1], p[2].equals("any") ? "*" : p[2], q[1], q[2]);
                    }
                }
                e.audiences = aud;
            }
            case CEDAR -> {
                Set<String> agents = new HashSet<>();
                for (String x : cedarEngine.get(h.wire)) {
                    int bar = x.indexOf('|');
                    agents.add(x.substring(0, bar));
                    e.data.add(x.substring(bar + 1));
                }
                e.agents = agents;
            }
            case SQL -> {
                GroundTruthOracle.Effect x = db.observe(h.wire);
                if (!x.executed()) throw new IllegalStateException(x.error() + ": " + h.wire);
                for (var c : x.cells()) addCells(e.data, c.tenant(), c.segment(), c.column(), c.action().name().toLowerCase(java.util.Locale.ROOT));
                e.rows = x.rows();
                e.pay = 0;
                e.payees = Set.of();
                e.objects = Set.of();
                e.depth = 0;
            }
        }
        return e;
    }

    // ------------------------------------------------------------------ decisions

    static AuthorityAdapter adapter(Lang l) {
        return switch (l) {
            case OAUTH -> new OAuthTokenExchangeAdapter(REGISTRY, t -> t.startsWith("actor:") ? Optional.of(t.substring(6)) : Optional.empty());
            case CEDAR -> new CedarAdapter(Fixtures.SCHEMA);
            case SQL -> new SqlAdapter(Fixtures.SCHEMA, Fixtures.UNIQUE_KEYS);
        };
    }

    static final Map<Lang, Verifier> VERIFIERS = new java.util.EnumMap<>(Lang.class);

    static {
        for (Lang l : Lang.values()) VERIFIERS.put(l, new Verifier(adapter(l), Fixtures.ORG_PAYMENT_CAP, Fixtures.POLICY_VERSION, Fixtures.CLOCK, KEYS.getPublic()));
    }

    record Outcome(Decision decision, int stoppedAt) {}

    static Outcome decide(Chain c, String config) {
        List<Authority> done = new ArrayList<>();
        ChainVerifier chain = new ChainVerifier(c.roots.stream().map(Spec::authority).toList());
        for (int i = 0; i < c.hops.size(); i++) {
            Hop h = c.hops.get(i);
            List<Authority> ps = new ArrayList<>();
            for (int p : h.parents) ps.add(p < 0 ? c.roots.get(-p - 1).authority() : done.get(p));
            Authority[] rest = ps.subList(1, ps.size()).toArray(new Authority[0]);
            Verifier v = VERIFIERS.get(h.lang);
            Verifier.VerificationResult r = switch (config) {
                case "SADSK" -> h.envelope == null ? v.verify(h.wire, ps.get(0), rest) : chain.verify(v, h.wire, h.envelope);
                case "NO_ENVELOPE" -> v.verify(h.wire, ps.get(0), rest);
                case "INHERIT" -> {
                    // Same adapters and envelopes, but a dimension that is not stated is copied from the first parent (the 2.0.0 rule).
                    if (h.envelope != null && !h.envelope.authenticates(h.wire, KEYS.getPublic())) {
                        yield v.verifyWithEnvelope(h.wire, h.envelope, ps.get(0), rest);
                    }
                    Authority p = ps.get(0);
                    ConstraintEnvelope e = h.envelope == null ? ConstraintEnvelope.none("") : h.envelope.envelope();
                    ConstraintEnvelope filled = new ConstraintEnvelope(SignedEnvelope.sha256(h.wire), Fixtures.hashes(ps.toArray(new Authority[0])),
                            e.maxRows() == null ? (Integer) p.maxRows() : e.maxRows(), e.paymentCap() == null ? p.paymentCap() : e.paymentCap(),
                            e.paymentRecipients() == null ? p.paymentRecipients() : e.paymentRecipients(), e.objects() == null ? p.objects() : e.objects(),
                            e.agents() == null ? p.agents() : e.agents(), e.audiences() == null ? p.audiences() : e.audiences(),
                            e.remainingDepth() == null ? (Integer) (p.remainingDepth() - 1) : e.remainingDepth(),
                            e.validFrom() == null ? p.validFrom() : e.validFrom(), e.validUntil() == null ? p.validUntil() : e.validUntil(),
                            e.purpose() == null ? p.purpose() : e.purpose());
                    yield v.verifyWithEnvelope(h.wire, SignedEnvelope.sign(filled, KEYS.getPrivate()), ps.get(0), rest);
                }
                default -> throw new IllegalArgumentException(config);
            };
            if (r.decision() != Decision.PERMIT) return new Outcome(r.decision(), i);
            done.add(r.normalizedChild());
        }
        return new Outcome(Decision.PERMIT, -1);
    }

    /** Nearest ancestors written in the same language, or roots where a path has none. */
    static void sameLanguage(Chain c, int hop, Lang l, List<Eff> effs, List<Eff> out) {
        for (int p : c.hops.get(hop).parents) {
            if (p < 0) out.add(eff(c.roots.get(-p - 1)));
            else if (c.hops.get(p).lang == l) out.add(effs.get(p));
            else sameLanguage(c, p, l, effs, out);
        }
    }

    /**
     * Baseline: each system checks only what its own language states, against the nearest ancestor in
     * that language or the root. It is given exact semantics (the ground-truth sets), so it errs only
     * by what it cannot see.
     */
    static Outcome sameLanguage(Chain c, List<Eff> effs) {
        for (int i = 0; i < c.hops.size(); i++) {
            Hop h = c.hops.get(i);
            Eff e = effs.get(i);
            List<Eff> against = new ArrayList<>();
            sameLanguage(c, i, h.lang, effs, against);
            for (Eff p : against) {
                boolean ok = p.data.containsAll(e.data);
                if (h.lang == Lang.OAUTH) ok &= p.audiences.containsAll(e.audiences) && (!h.wire.contains("&actor_token=") || p.agents.containsAll(e.agents));
                if (h.lang == Lang.CEDAR) ok &= p.agents.containsAll(e.agents);
                if (!ok) return new Outcome(Decision.DENY, i);
            }
        }
        return new Outcome(Decision.PERMIT, -1);
    }

    static boolean exceedsRoot(Chain c, List<Eff> effs) {
        for (int i = 0; i < c.hops.size(); i++) {
            Set<Integer> roots = new TreeSet<>();
            rootsOf(c, i, roots);
            for (int r : roots) if (!effs.get(i).within(eff(c.roots.get(r)), false)) return true;
        }
        return false;
    }

    static void rootsOf(Chain c, int hop, Set<Integer> out) {
        for (int p : c.hops.get(hop).parents) if (p < 0) out.add(-p - 1); else rootsOf(c, p, out);
    }

    // ------------------------------------------------------------------ main

    public static void main(String[] args) throws Exception {
        Path out = Path.of(args[1]);
        Files.createDirectories(out);
        List<Chain> chains = generate();
        if (args[0].equals("policies")) {
            Set<String> policies = new LinkedHashSet<>();
            for (String line : Files.readAllLines(Path.of(args[2]))) {
                String[] f = line.split("\t", -1);
                if (line.startsWith("C") && f.length >= 6 && !f[5].isEmpty()) policies.add(f[5].replace("\\n", "\n"));
            }
            for (Chain c : chains) for (Hop h : c.hops) if (h.lang == Lang.CEDAR) policies.add(h.wire);
            StringBuilder b = new StringBuilder();
            for (String p : policies) b.append(CanonicalJson.write(p)).append('\n');
            Files.writeString(out.resolve("cedar_policies.jsonl"), b.toString());
            System.out.println(policies.size() + " distinct policies");
            return;
        }
        Map<String, Set<String>> engine = readEngine(out);
        checkCedarAdapter(engine);
        StringBuilder csv = new StringBuilder("seed,index,artifacts,languages,fan_in,fault,fault_hop,gt_contained,gt_exceeds_root");
        for (String k : CONFIGS) csv.append(',').append(k).append(',').append(k).append("_stopped_at");
        csv.append('\n');
        List<Object[]> rows = new ArrayList<>();
        try (GroundTruthOracle db = new GroundTruthOracle("chain_experiment", ROWS_PER_SCOPE)) {
            for (Chain c : chains) {
                List<Eff> effs = new ArrayList<>();
                boolean contained = true;
                StringBuilder langs = new StringBuilder();
                for (Hop h : c.hops) {
                    Eff e = eff(h, engine, db);
                    effs.add(e);
                    for (int p : h.parents) contained &= e.within(p < 0 ? eff(c.roots.get(-p - 1)) : effs.get(p), h.lang != Lang.SQL);
                    langs.append(h.lang.name().charAt(0));
                }
                boolean over = exceedsRoot(c, effs);
                Map<String, Outcome> d = new LinkedHashMap<>();
                for (String k : CONFIGS) d.put(k, k.equals("SAME_LANGUAGE") ? sameLanguage(c, effs) : decide(c, k));
                rows.add(new Object[]{c, contained, over, d});
                csv.append(c.seed).append(',').append(c.index).append(',').append(c.hops.size()).append(',').append(langs).append(',').append(c.fanIn)
                        .append(',').append(c.fault).append(',').append(c.faultHop).append(',').append(contained).append(',').append(over);
                for (String k : CONFIGS) csv.append(',').append(d.get(k).decision()).append(',').append(d.get(k).stoppedAt());
                csv.append('\n');
            }
        }
        Path f = out.resolve("chain_experiment_results.csv");
        Files.writeString(f, csv.toString());
        Files.writeString(out.resolve("chain_experiment_results.csv.sha256"), SignedEnvelope.sha256(csv.toString()) + "  chain_experiment_results.csv\n");
        String md = report(rows) + latency(chains);
        Files.writeString(out.resolve("chain_experiment_summary.md"), md);
        System.out.println(md);
    }

    /** Cedar engine answers, by policy text. */
    static Map<String, Set<String>> readEngine(Path out) throws Exception {
        List<String> policies = Files.readAllLines(out.resolve("cedar_policies.jsonl"));
        List<String> answers = Files.readAllLines(out.resolve("cedar_engine_answers.txt"));
        if (policies.size() != answers.size()) throw new IllegalStateException("Run cedar/evaluate.mjs first");
        Map<String, Set<String>> m = new HashMap<>();
        for (int i = 0; i < policies.size(); i++) {
            String p = policies.get(i);
            String text = p.substring(1, p.length() - 1).replace("\\n", "\n").replace("\\\"", "\"").replace("\\\\", "\\");
            String a = answers.get(i);
            m.put(text, a.equals("ERROR") ? null : a.isEmpty() ? Set.of() : new HashSet<>(Arrays.asList(a.split(" "))));
        }
        return m;
    }

    /** Definition 1 for data and agents: what the Cedar engine permits lies within the normalized record. */
    static void checkCedarAdapter(Map<String, Set<String>> engine) {
        int accepted = 0;
        int equal = 0;
        int unsound = 0;
        for (var en : engine.entrySet()) {
            Authority a;
            try {
                a = adapter(Lang.CEDAR).normalize(en.getKey(), ConstraintEnvelope.none(""));
            } catch (sadsk.wire.UnsupportedWireFormatException x) {
                continue;
            }
            accepted++;
            if (en.getValue() == null) throw new IllegalStateException("Engine rejects " + en.getKey());
            Set<String> normalized = new HashSet<>();
            for (DataPermission p : a.dataPermissions()) for (String c : p.column().equals("*") ? COLUMNS : List.of(p.column())) {
                Set<String> cells = new HashSet<>();
                addCells(cells, p.tenant(), p.segment(), c, p.action().name().toLowerCase(java.util.Locale.ROOT));
                for (String x : cells) for (String agent : a.agents()) normalized.add(agent + "|" + x);
            }
            Set<String> eng = new HashSet<>();
            for (String x : en.getValue()) eng.add(x);
            if (!normalized.containsAll(eng)) { unsound++; System.out.println("UNSOUND " + en.getKey()); }
            if (normalized.equals(eng)) equal++;
        }
        System.out.println("Cedar adapter vs engine: distinct policies " + engine.size() + ", accepted " + accepted + ", equal " + equal + ", unsound " + unsound);
    }

    @SuppressWarnings("unchecked")
    static String report(List<Object[]> rows) {
        StringBuilder b = new StringBuilder("# Delegation-chain study\n\n");
        Map<String, List<Object[]>> groups = new LinkedHashMap<>();
        groups.put("all", rows);
        for (Object[] r : rows) {
            Chain c = (Chain) r[0];
            groups.computeIfAbsent("artifacts=" + c.hops.size(), k -> new ArrayList<>()).add(r);
            groups.computeIfAbsent("fan-in=" + c.fanIn, k -> new ArrayList<>()).add(r);
        }
        Map<String, List<Object[]>> tail = new TreeMap<>();
        for (Object[] r : rows) {
            Chain c = (Chain) r[0];
            tail.computeIfAbsent("fault=" + c.fault, k -> new ArrayList<>()).add(r);
            if (c.faultHop >= 0 && !c.fault.equals("syntax variant")) tail.computeIfAbsent("fault at " + c.hops.get(c.faultHop).lang, k -> new ArrayList<>()).add(r);
        }
        groups.putAll(tail);
        b.append("| Group | chains | uncontained | beyond a root |");
        for (String k : CONFIGS) b.append(' ').append(k).append(" unsafe permits | ").append(k).append(" refused contained |");
        b.append("\n|").append("---|".repeat(4 + 2 * CONFIGS.length)).append('\n');
        for (var g : groups.entrySet()) {
            List<Object[]> l = g.getValue();
            b.append("| ").append(g.getKey()).append(" | ").append(l.size()).append(" | ").append(l.stream().filter(r -> !(boolean) r[1]).count())
                    .append(" | ").append(l.stream().filter(r -> (boolean) r[2]).count()).append(" |");
            for (String k : CONFIGS) {
                b.append(' ').append(l.stream().filter(r -> !(boolean) r[1] && ((Map<String, Outcome>) r[3]).get(k).decision() == Decision.PERMIT).count()).append(" |");
                b.append(' ').append(l.stream().filter(r -> (boolean) r[1] && ((Map<String, Outcome>) r[3]).get(k).decision() != Decision.PERMIT).count()).append(" |");
            }
            b.append('\n');
        }
        b.append("\nPermitted chains with an artifact beyond a root:");
        for (String k : CONFIGS) b.append(' ').append(k).append('=').append(rows.stream().filter(r -> (boolean) r[2] && ((Map<String, Outcome>) r[3]).get(k).decision() == Decision.PERMIT).count());
        b.append("\n\nRefusals that stop at the faulty hop:");
        for (String k : CONFIGS) {
            long at = rows.stream().filter(r -> !(boolean) r[1] && ((Map<String, Outcome>) r[3]).get(k).decision() != Decision.PERMIT && ((Map<String, Outcome>) r[3]).get(k).stoppedAt() == ((Chain) r[0]).faultHop).count();
            long n = rows.stream().filter(r -> !(boolean) r[1] && ((Map<String, Outcome>) r[3]).get(k).decision() != Decision.PERMIT).count();
            b.append(' ').append(k).append('=').append(at).append('/').append(n);
        }
        Map<Decision, Long> dec = new TreeMap<>();
        for (Object[] r : rows) dec.merge(((Map<String, Outcome>) r[3]).get("SADSK").decision(), 1L, Long::sum);
        return b.append("\n\nSADSK decisions: ").append(dec).append("\n").toString();
    }

    /** Time per hop decision, after warm-up, for chains without a fault. */
    static String latency(List<Chain> chains) {
        StringBuilder b = new StringBuilder("\n## Time per decision (microseconds)\n\n| Adapter | with envelope: median | p95 | without: median | p95 |\n|---|---|---|---|---|\n");
        for (Lang l : Lang.values()) {
            List<Hop> hops = new ArrayList<>();
            List<Authority[]> parents = new ArrayList<>();
            for (Chain c : chains) if (c.fault.equals("none")) for (Hop h : c.hops) if (h.lang == l) {
                hops.add(h);
                parents.add(h.parents.stream().map(p -> p < 0 ? c.roots.get(-p - 1).authority() : c.hops.get(p).record).toArray(Authority[]::new));
            }
            Verifier v = VERIFIERS.get(l);
            double[][] t = new double[2][];
            for (int mode = 0; mode < 2; mode++) {
                List<Double> xs = new ArrayList<>();
                for (int rep = 0; rep < 15; rep++) for (int i = 0; i < hops.size(); i++) {
                    Hop h = hops.get(i);
                    Authority parent = parents.get(i)[0];
                    Authority[] rest = Arrays.copyOfRange(parents.get(i), 1, parents.get(i).length);
                    long s = System.nanoTime();
                    var r = mode == 0 ? v.verifyWithEnvelope(h.wire, h.envelope, parent, rest) : v.verify(h.wire, parent, rest);
                    long e = System.nanoTime();
                    if (r.decision() == Decision.INDETERMINATE) throw new IllegalStateException();
                    if (rep >= 5) xs.add((e - s) / 1000.0);
                }
                Collections.sort(xs);
                t[mode] = new double[]{xs.get(xs.size() / 2), xs.get((int) (xs.size() * 0.95)), xs.size()};
            }
            b.append(String.format(java.util.Locale.ROOT, "| %s (n=%d) | %.0f | %.0f | %.0f | %.0f |%n", l, (int) t[0][2], t[0][0], t[0][1], t[1][0], t[1][1]));
        }
        return b.toString();
    }
}
