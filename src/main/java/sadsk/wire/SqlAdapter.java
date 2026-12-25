package sadsk.wire;

import java.math.BigDecimal;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

import sadsk.canonical.Authority;
import sadsk.model.Action;
import sadsk.model.ConstraintEnvelope;
import sadsk.model.DataPermission;

/**
 * Sound SQL adapter for a deliberately small grammar (ISO/IEC 9075 core subset; validated by
 * round trip against H2 2.x). Accepted grammar (keywords case-insensitive):
 *
 * <pre>
 * stmt   := select | update | delete
 * select := SELECT ( '*' | col (',' col)* ) FROM table [where] [LIMIT uint]
 * update := UPDATE table SET col '=' lit (',' col '=' lit)* [where]
 * delete := DELETE FROM table [where]
 * where  := WHERE col '=' lit (AND col '=' lit)*
 * lit    := 'string' | uint
 * </pre>
 *
 * Everything else (OR, NOT, IN, LIKE, comparison operators, parentheses, functions, comments,
 * quoted identifiers, qualified names, aliases, joins, multiple statements, non-ASCII input,
 * unknown tables or columns) raises {@link UnsupportedWireFormatException}.
 *
 * <p>Soundness rules: a missing tenant/segment predicate is the wildcard "*"; columns in
 * non-scoping predicates are READ (a predicate discloses information); a missing LIMIT is
 * unbounded unless the statement fixes the table's administrator-declared unique key (at most
 * one row). Nothing is inherited from the parent. Executing SQL delegates nothing, so the child
 * depth is zero. Premise: approved tables have no triggers, cascades or view side effects.</p>
 *
 * <p>The extended profile ({@link #extended}, grammar 3.1.0) serves schemas whose scoping columns
 * and keys differ by table, and adds:</p>
 * <pre>
 * select := ... [ORDER BY col [ASC|DESC] (',' col [ASC|DESC])*] [LIMIT uint]
 * insert := INSERT INTO table '(' col (',' col)* ')' VALUES '(' val (',' val)* ')'
 * SET       col '=' ( val | col ('+'|'-') num )
 * WHERE     col ('=' | '&lt;' | '&lt;=' | '&gt;' | '&gt;=') val
 * val    := 'string' | ['-'] uint ['.' uint] | NULL (NULL only in SET and VALUES)
 * </pre>
 * Only an equality fixes a tenant or segment, and its value must be an integer without a sign,
 * leading zero or fraction: this profile is for integer scoping columns. An INSERT must state both, writes one row and needs
 * WRITE on the whole row, because unlisted columns receive defaults. A table without a scoping
 * column has the wildcard there.
 */
public final class SqlAdapter implements AuthorityAdapter {
    public static final String TENANT_COLUMN = "tenant_id";
    public static final String SEGMENT_COLUMN = "segment";
    private static final Set<String> KEYWORDS = Set.of(
            "select", "from", "where", "and", "or", "not", "limit", "update", "set", "delete",
            "insert", "into", "values", "join", "union", "with", "in", "like", "is", "null",
            "between", "exists", "as", "on", "group", "order", "by", "having", "offset", "fetch",
            "call", "execute", "returning", "case", "when", "then", "else", "end", "merge",
            "truncate", "drop", "alter", "create", "grant", "revoke", "top", "distinct", "all");

    /**
     * Administrator-approved metadata of one table. A null scoping column means that the table has none.
     *
     * @param keys column sets of which each identifies at most one row
     */
    public record TableSpec(Set<String> columns, String tenantColumn, String segmentColumn, Set<Set<String>> keys) {}

    private final Map<String, TableSpec> tables;
    private final boolean envelopeRowsForSelect;
    private final boolean extended;

    /**
     * @param tableColumns administrator-approved schema metadata: table -> columns
     * @param uniqueKeys   administrator-approved single-column unique keys: table -> column
     */
    public SqlAdapter(Map<String, Set<String>> tableColumns, Map<String, String> uniqueKeys) {
        this(tableColumns, uniqueKeys, false);
    }

    /**
     * @param envelopeRowsForSelect use the envelope's row bound for a SELECT that states none. Set it
     *                              only if the enforcement point stops returning rows at that bound.
     *                              Writes stay unbounded, because their effect cannot be cut short.
     */
    public SqlAdapter(Map<String, Set<String>> tableColumns, Map<String, String> uniqueKeys, boolean envelopeRowsForSelect) {
        this(baseTables(tableColumns, uniqueKeys), envelopeRowsForSelect, false);
    }

    private SqlAdapter(Map<String, TableSpec> tables, boolean envelopeRowsForSelect, boolean extended) {
        this.tables = Map.copyOf(tables);
        this.envelopeRowsForSelect = envelopeRowsForSelect;
        this.extended = extended;
    }

    /** The extended profile. Table and column names must be lower case. */
    public static SqlAdapter extended(Map<String, TableSpec> tables) { return new SqlAdapter(tables, false, true); }

    private static Map<String, TableSpec> baseTables(Map<String, Set<String>> tableColumns, Map<String, String> uniqueKeys) {
        Map<String, TableSpec> m = new LinkedHashMap<>();
        tableColumns.forEach((t, cols) -> {
            Set<String> lower = new LinkedHashSet<>();
            cols.forEach(c -> lower.add(c.toLowerCase(Locale.ROOT)));
            String key = uniqueKeys.get(t.toLowerCase(Locale.ROOT));
            m.put(t.toLowerCase(Locale.ROOT), new TableSpec(Set.copyOf(lower), TENANT_COLUMN, SEGMENT_COLUMN, key == null ? Set.of() : Set.of(Set.of(key))));
        });
        return m;
    }

    @Override public String name() { return "sql-iso9075-core-subset"; }
    @Override public String grammarVersion() { return extended ? "3.1.0" : "3.0.0"; }

    @Override
    public Authority normalize(String wire, ConstraintEnvelope envelope) throws UnsupportedWireFormatException {
        Parser p = new Parser(tokenize(wire, extended));
        Action action;
        String table;
        List<String> projection = new ArrayList<>();
        boolean star = false;
        Map<String, String> where = new LinkedHashMap<>();
        // Columns whose values a statement uses without fixing them: ranges, sort keys, increments.
        Set<String> used = new LinkedHashSet<>();
        boolean insert = false;
        Integer limit = null;

        String head = p.keyword();
        switch (head) {
            case "select" -> {
                action = Action.READ;
                if (p.peekSymbol("*")) { p.symbol("*"); star = true; }
                else {
                    projection.add(p.identifier());
                    while (p.peekSymbol(",")) { p.symbol(","); projection.add(p.identifier()); }
                }
                p.expectKeyword("from");
                table = p.identifier();
                if (p.peekKeyword("where")) parseWhere(p, where, used);
                if (extended && p.peekKeyword("order")) {
                    p.expectKeyword("order");
                    p.expectKeyword("by");
                    do {
                        if (p.peekSymbol(",")) p.symbol(",");
                        used.add(p.identifier());
                        if (p.peekKeyword("asc")) p.expectKeyword("asc"); else if (p.peekKeyword("desc")) p.expectKeyword("desc");
                    } while (p.peekSymbol(","));
                }
                if (p.peekKeyword("limit")) { p.expectKeyword("limit"); limit = p.uint(); }
            }
            case "update" -> {
                action = Action.WRITE;
                table = p.identifier();
                p.expectKeyword("set");
                Set<String> assigned = new LinkedHashSet<>();
                do {
                    if (!assigned.isEmpty()) p.symbol(",");
                    String col = p.identifier();
                    p.symbol("=");
                    if (!extended) p.literal();
                    else if (p.peekKeyword(col)) {
                        p.identifier();
                        p.symbol(p.peekSymbol("+") ? "+" : "-");
                        p.number();
                        used.add(col);
                    } else p.value();
                    if (!assigned.add(col)) throw new UnsupportedWireFormatException("Duplicate SET column: " + col);
                } while (p.peekSymbol(","));
                projection.addAll(assigned);
                if (p.peekKeyword("where")) parseWhere(p, where, used);
            }
            case "delete" -> {
                action = Action.DELETE;
                p.expectKeyword("from");
                table = p.identifier();
                if (p.peekKeyword("where")) parseWhere(p, where, used);
            }
            case "insert" -> {
                if (!extended) throw new UnsupportedWireFormatException("Unsupported statement: insert");
                action = Action.WRITE;
                insert = true;
                p.expectKeyword("into");
                table = p.identifier();
                List<String> cols = new ArrayList<>();
                p.symbol("(");
                cols.add(p.identifier());
                while (p.peekSymbol(",")) { p.symbol(","); cols.add(p.identifier()); }
                p.symbol(")");
                p.expectKeyword("values");
                p.symbol("(");
                for (int i = 0; i < cols.size(); i++) {
                    if (i > 0) p.symbol(",");
                    // The values play the part of equality predicates: they fix the scope of the new row.
                    if (where.putIfAbsent(cols.get(i), p.value()) != null) throw new UnsupportedWireFormatException("Duplicate column: " + cols.get(i));
                }
                p.symbol(")");
            }
            default -> throw new UnsupportedWireFormatException("Unsupported statement: " + head);
        }
        p.expectEnd();

        TableSpec spec = tables.get(table);
        if (spec == null) throw new UnsupportedWireFormatException("Unknown table: " + table);
        Set<String> known = spec.columns();
        String tenantColumn = spec.tenantColumn();
        String segmentColumn = spec.segmentColumn();
        for (String c : projection) requireColumn(known, table, c);
        for (String c : where.keySet()) requireColumn(known, table, c);
        for (String c : used) requireColumn(known, table, c);
        if (action == Action.WRITE && (projection.contains(tenantColumn) || projection.contains(segmentColumn))) {
            throw new UnsupportedWireFormatException("Updating tenant/segment columns moves rows across scopes");
        }

        String tenant = tenantColumn == null ? "*" : where.getOrDefault(tenantColumn, "*");
        String segment = segmentColumn == null ? "*" : where.getOrDefault(segmentColumn, "*");
        // The database compares 2, 2.0 and '02' as equal; the record must name the scope in one way.
        if (extended && !(canonicalScope(tenant) && canonicalScope(segment))) throw new UnsupportedWireFormatException("Tenant and segment must be plain integers");
        if (insert && (tenantColumn != null && !where.containsKey(tenantColumn) || segmentColumn != null && !where.containsKey(segmentColumn))) {
            throw new UnsupportedWireFormatException("An inserted row must state its tenant and segment");
        }

        Set<String> readColumns = new LinkedHashSet<>();
        Set<String> effectColumns = new LinkedHashSet<>();
        switch (action) {
            case READ -> readColumns.addAll(star ? sorted(known) : projection);
            case WRITE -> { if (insert) effectColumns.add("*"); else effectColumns.addAll(projection); }
            case DELETE -> effectColumns.add("*");
        }
        if (!insert) for (String c : where.keySet()) {
            if (!c.equals(tenantColumn) && !c.equals(segmentColumn)) readColumns.add(c);
        }
        readColumns.addAll(used);

        Set<DataPermission> permissions = new LinkedHashSet<>();
        for (String c : readColumns) permissions.add(new DataPermission(tenant, segment, table, c, Action.READ));
        for (String c : effectColumns) permissions.add(new DataPermission(tenant, segment, table, c, action));

        int maxRows = Authority.UNBOUNDED_ROWS;
        if (insert || spec.keys().stream().anyMatch(where.keySet()::containsAll)) maxRows = 1;
        if (limit != null) maxRows = Math.min(maxRows, limit);
        if (envelopeRowsForSelect && action == Action.READ && maxRows == Authority.UNBOUNDED_ROWS && envelope.maxRows() != null) {
            maxRows = envelope.maxRows();
        }

        // The grammar has no payment, object or delegation effect, so those dimensions are empty.
        // Agent, audience, validity and purpose are properties of the session, not the statement:
        // they come from the envelope or stay unbounded. An envelope row bound is used only if the deployment enables it.
        return Authority.constrainedBy(permissions, envelope).maxRows(maxRows)
                .paymentCap(BigDecimal.ZERO).paymentRecipients(Set.of()).objects(Set.of())
                .remainingDepth(0).build();
    }

    private static boolean canonicalScope(String v) { return v.equals("*") || v.matches("0|[1-9][0-9]*"); }

    private static List<String> sorted(Set<String> s) {
        List<String> l = new ArrayList<>(s);
        l.sort(null);
        return l;
    }

    private static void requireColumn(Set<String> known, String table, String c) throws UnsupportedWireFormatException {
        if (!known.contains(c)) throw new UnsupportedWireFormatException("Unknown column " + table + "." + c);
    }

    private void parseWhere(Parser p, Map<String, String> where, Set<String> used) throws UnsupportedWireFormatException {
        p.expectKeyword("where");
        boolean first = true;
        do {
            if (!first) p.expectKeyword("and");
            first = false;
            String col = p.identifier();
            if (extended && !p.peekSymbol("=")) {
                p.comparison();
                p.constant();
                used.add(col);
                continue;
            }
            p.symbol("=");
            String value = extended ? p.constant() : p.literal();
            if (where.putIfAbsent(col, value) != null) {
                throw new UnsupportedWireFormatException("Repeated predicate on column: " + col);
            }
        } while (p.peekKeyword("and"));
    }

    private enum Kind { WORD, STRING, NUMBER, SYMBOL }

    private record Token(Kind kind, String text) {}

    static List<Token> tokenize(String wire, boolean extended) throws UnsupportedWireFormatException {
        if (wire == null) throw new UnsupportedWireFormatException("Null statement");
        List<Token> tokens = new ArrayList<>();
        int i = 0;
        int n = wire.length();
        while (i < n) {
            char c = wire.charAt(i);
            if (c > 0x7E) throw new UnsupportedWireFormatException("Non-ASCII input is unsupported");
            if (c == ' ' || c == '\t' || c == '\n' || c == '\r') { i++; continue; }
            if (c == '-' && i + 1 < n && wire.charAt(i + 1) == '-') throw new UnsupportedWireFormatException("SQL comments are unsupported");
            if (c == '/' && i + 1 < n && wire.charAt(i + 1) == '*') throw new UnsupportedWireFormatException("SQL comments are unsupported");
            if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_') {
                int s = i;
                while (i < n && isWordChar(wire.charAt(i))) i++;
                tokens.add(new Token(Kind.WORD, wire.substring(s, i).toLowerCase(Locale.ROOT)));
            } else if (c >= '0' && c <= '9') {
                int s = i;
                while (i < n && wire.charAt(i) >= '0' && wire.charAt(i) <= '9') i++;
                if (extended && i + 1 < n && wire.charAt(i) == '.' && Character.isDigit(wire.charAt(i + 1))) {
                    i++;
                    while (i < n && wire.charAt(i) >= '0' && wire.charAt(i) <= '9') i++;
                }
                if (i < n && (isWordChar(wire.charAt(i)) || wire.charAt(i) == '.')) {
                    throw new UnsupportedWireFormatException("Unsupported numeric literal");
                }
                tokens.add(new Token(Kind.NUMBER, wire.substring(s, i)));
            } else if (c == '\'') {
                StringBuilder sb = new StringBuilder();
                i++;
                while (true) {
                    if (i >= n) throw new UnsupportedWireFormatException("Unterminated string literal");
                    char d = wire.charAt(i);
                    if (d == '\'') {
                        if (i + 1 < n && wire.charAt(i + 1) == '\'') { sb.append('\''); i += 2; continue; }
                        i++;
                        break;
                    }
                    if (d < 0x20 || d > 0x7E) throw new UnsupportedWireFormatException("Control or non-ASCII character in literal");
                    sb.append(d);
                    i++;
                }
                tokens.add(new Token(Kind.STRING, sb.toString()));
            } else if (c == ',' || c == '=' || c == '*') {
                tokens.add(new Token(Kind.SYMBOL, String.valueOf(c)));
                i++;
            } else if (extended && (c == '<' || c == '>')) {
                boolean orEqual = i + 1 < n && wire.charAt(i + 1) == '=';
                if (!orEqual && i + 1 < n && "<>".indexOf(wire.charAt(i + 1)) >= 0) throw new UnsupportedWireFormatException("Unsupported operator");
                tokens.add(new Token(Kind.SYMBOL, orEqual ? c + "=" : String.valueOf(c)));
                i += orEqual ? 2 : 1;
            } else if (extended && "()+-".indexOf(c) >= 0) {
                tokens.add(new Token(Kind.SYMBOL, String.valueOf(c)));
                i++;
            } else {
                throw new UnsupportedWireFormatException("Unsupported character: '" + c + "'");
            }
        }
        return tokens;
    }

    private static boolean isWordChar(char c) {
        return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_';
    }

    private static final class Parser {
        private final List<Token> tokens;
        private int pos;

        Parser(List<Token> tokens) { this.tokens = tokens; }

        private Token next() throws UnsupportedWireFormatException {
            if (pos >= tokens.size()) throw new UnsupportedWireFormatException("Unexpected end of statement");
            return tokens.get(pos++);
        }

        boolean peekKeyword(String kw) {
            return pos < tokens.size() && tokens.get(pos).kind == Kind.WORD && tokens.get(pos).text.equals(kw);
        }

        boolean peekSymbol(String s) {
            return pos < tokens.size() && tokens.get(pos).kind == Kind.SYMBOL && tokens.get(pos).text.equals(s);
        }

        String keyword() throws UnsupportedWireFormatException {
            Token t = next();
            if (t.kind != Kind.WORD || !KEYWORDS.contains(t.text)) throw new UnsupportedWireFormatException("Expected keyword");
            return t.text;
        }

        void expectKeyword(String kw) throws UnsupportedWireFormatException {
            Token t = next();
            if (t.kind != Kind.WORD || !t.text.equals(kw)) throw new UnsupportedWireFormatException("Expected " + kw.toUpperCase(Locale.ROOT));
        }

        void symbol(String s) throws UnsupportedWireFormatException {
            Token t = next();
            if (t.kind != Kind.SYMBOL || !t.text.equals(s)) throw new UnsupportedWireFormatException("Expected '" + s + "'");
        }

        String identifier() throws UnsupportedWireFormatException {
            Token t = next();
            if (t.kind != Kind.WORD || KEYWORDS.contains(t.text)) throw new UnsupportedWireFormatException("Expected identifier");
            return t.text;
        }

        String literal() throws UnsupportedWireFormatException {
            Token t = next();
            if (t.kind != Kind.STRING && t.kind != Kind.NUMBER) throw new UnsupportedWireFormatException("Expected literal");
            return t.text;
        }

        /** A number with an optional sign. */
        String number() throws UnsupportedWireFormatException {
            boolean negative = peekSymbol("-");
            if (negative) symbol("-");
            Token t = next();
            if (t.kind != Kind.NUMBER) throw new UnsupportedWireFormatException("Expected number");
            return negative ? "-" + t.text : t.text;
        }

        String constant() throws UnsupportedWireFormatException {
            return pos < tokens.size() && tokens.get(pos).kind == Kind.STRING ? next().text : number();
        }

        /** A constant or NULL. */
        String value() throws UnsupportedWireFormatException {
            if (!peekKeyword("null")) return constant();
            expectKeyword("null");
            return "null";
        }

        void comparison() throws UnsupportedWireFormatException {
            Token t = next();
            if (t.kind != Kind.SYMBOL || !Set.of("<", "<=", ">", ">=").contains(t.text)) throw new UnsupportedWireFormatException("Expected comparison");
        }

        int uint() throws UnsupportedWireFormatException {
            Token t = next();
            if (t.kind != Kind.NUMBER || t.text.length() > 9 || t.text.indexOf('.') >= 0) throw new UnsupportedWireFormatException("Unsupported LIMIT");
            return Integer.parseInt(t.text);
        }

        void expectEnd() throws UnsupportedWireFormatException {
            if (pos != tokens.size()) throw new UnsupportedWireFormatException("Unsupported trailing construct: " + tokens.get(pos).text);
        }
    }
}

