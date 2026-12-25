package sadsk.wire;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

import sadsk.canonical.Authority;
import sadsk.model.Action;
import sadsk.model.ConstraintEnvelope;
import sadsk.model.DataPermission;

/**
 * Adapter for a single Cedar permit policy in a fully-constrained subset of the Cedar policy
 * grammar (Cedar language reference, "Policy" grammar):
 *
 * <pre>
 * policy := 'permit' '(' 'principal' '==' 'Agent' '::' str ','
 *                        'action' ( '==' act | 'in' '[' act (',' act)* ']' ) ','
 *                        'resource' '==' ( 'Table' '::' str | 'Column' '::' str ) ')'
 *           [ 'when' '{' cond ('&&' cond)* '}' ] ';'
 * act    := 'Action' '::' ( '"read"' | '"write"' | '"delete"' )
 * cond   := 'context' '.' ( 'tenant' | 'segment' ) '==' str
 * </pre>
 *
 * Unsupported and therefore INDETERMINATE: forbid (requires whole-policy-set evaluation), unless,
 * unconstrained or hierarchical ('in') principal/resource scopes, annotations, comments, string
 * escapes, has/like/is operators, '||', '!', multiple policies, unknown entity types, Column ids
 * that are not "table.column", and tables or columns absent from approved metadata.
 * A Cedar grant to another principal is a delegation hop, so the child depth must be strictly below
 * the parent's. Rows, payment, recipients, objects, audience, depth, validity and purpose are not
 * expressible in this subset: they come from the envelope or are unbounded. The result describes
 * the authority conferred by this policy, not everything a policy set grants the principal.
 */
public final class CedarAdapter implements AuthorityAdapter {
    private final Map<String, Set<String>> tableColumns;

    public CedarAdapter(Map<String, Set<String>> tableColumns) {
        this.tableColumns = Map.copyOf(tableColumns);
    }

    @Override public String name() { return "cedar-permit-constrained-subset"; }
    @Override public String grammarVersion() { return "3.0.0"; }
    @Override public boolean delegationHop() { return true; }

    @Override
    public Authority normalize(String wire, ConstraintEnvelope envelope) throws UnsupportedWireFormatException {
        P p = new P(tokenize(wire));
        p.word("permit");
        p.word("(");
        p.word("principal");
        p.word("==");
        String agent = p.entity("Agent");
        p.word(",");

        p.word("action");
        Set<Action> actions = new LinkedHashSet<>();
        if (p.peek("==")) {
            p.word("==");
            actions.add(action(p.entity("Action")));
        } else if (p.peek("in")) {
            p.word("in");
            p.word("[");
            actions.add(action(p.entity("Action")));
            while (p.peek(",")) { p.word(","); actions.add(action(p.entity("Action"))); }
            p.word("]");
        } else throw new UnsupportedWireFormatException("Unconstrained or unsupported action scope");
        p.word(",");

        p.word("resource");
        p.word("==");
        String type = p.ident();
        p.word("::");
        String id = p.str();
        String table;
        String column;
        if (type.equals("Table")) {
            table = id;
            column = "*";
        } else if (type.equals("Column")) {
            int dot = id.indexOf('.');
            if (dot <= 0 || dot != id.lastIndexOf('.') || dot == id.length() - 1) {
                throw new UnsupportedWireFormatException("Column id must be table.column");
            }
            table = id.substring(0, dot);
            column = id.substring(dot + 1);
        } else throw new UnsupportedWireFormatException("Unknown resource entity type: " + type);
        Set<String> known = tableColumns.get(table);
        if (known == null) throw new UnsupportedWireFormatException("Unknown table: " + table);
        if (!column.equals("*") && !known.contains(column)) throw new UnsupportedWireFormatException("Unknown column: " + id);
        p.word(")");

        Map<String, String> ctx = new LinkedHashMap<>();
        if (p.peek("when")) {
            p.word("when");
            p.word("{");
            do {
                if (!ctx.isEmpty()) p.word("&&");
                p.word("context");
                p.word(".");
                String attr = p.ident();
                if (!attr.equals("tenant") && !attr.equals("segment")) {
                    throw new UnsupportedWireFormatException("Unsupported context attribute: " + attr);
                }
                p.word("==");
                if (ctx.putIfAbsent(attr, p.str()) != null) throw new UnsupportedWireFormatException("Repeated condition: " + attr);
            } while (p.peek("&&"));
            p.word("}");
        }
        p.word(";");
        p.end();

        String tenant = ctx.getOrDefault("tenant", "*");
        String segment = ctx.getOrDefault("segment", "*");
        Set<DataPermission> data = new LinkedHashSet<>();
        for (Action a : actions) {
            data.add(new DataPermission(tenant, segment, table, a == Action.DELETE ? "*" : column, a));
        }
        return Authority.constrainedBy(data, envelope).agents(Set.of(agent)).build();
    }

    private static Action action(String id) throws UnsupportedWireFormatException {
        return switch (id) {
            case "read" -> Action.READ;
            case "write" -> Action.WRITE;
            case "delete" -> Action.DELETE;
            default -> throw new UnsupportedWireFormatException("Unknown Cedar action: " + id);
        };
    }

    private record T(boolean string, String text) {}

    private static List<T> tokenize(String s) throws UnsupportedWireFormatException {
        if (s == null) throw new UnsupportedWireFormatException("Null policy");
        List<T> out = new ArrayList<>();
        int i = 0;
        while (i < s.length()) {
            char c = s.charAt(i);
            if (c > 0x7E) throw new UnsupportedWireFormatException("Non-ASCII input is unsupported");
            if (c == ' ' || c == '\t' || c == '\n' || c == '\r') { i++; continue; }
            if (c == '/' && i + 1 < s.length() && s.charAt(i + 1) == '/') throw new UnsupportedWireFormatException("Comments are unsupported");
            if (c == '@') throw new UnsupportedWireFormatException("Annotations are unsupported");
            if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_') {
                int st = i;
                while (i < s.length() && (Character.isLetterOrDigit(s.charAt(i)) || s.charAt(i) == '_')) i++;
                out.add(new T(false, s.substring(st, i)));
            } else if (c == '"') {
                int st = ++i;
                while (i < s.length() && s.charAt(i) != '"') {
                    if (s.charAt(i) == '\\') throw new UnsupportedWireFormatException("String escapes are unsupported");
                    if (s.charAt(i) < 0x20) throw new UnsupportedWireFormatException("Control character in string");
                    i++;
                }
                if (i >= s.length()) throw new UnsupportedWireFormatException("Unterminated string");
                out.add(new T(true, s.substring(st, i)));
                i++;
            } else if (s.startsWith("==", i) || s.startsWith("::", i) || s.startsWith("&&", i)) {
                out.add(new T(false, s.substring(i, i + 2)));
                i += 2;
            } else if ("(),.{}[];".indexOf(c) >= 0) {
                out.add(new T(false, String.valueOf(c)));
                i++;
            } else throw new UnsupportedWireFormatException("Unsupported Cedar token: '" + c + "'");
        }
        return out;
    }

    private static final class P {
        private final List<T> t;
        private int pos;

        P(List<T> t) { this.t = t; }

        private T next() throws UnsupportedWireFormatException {
            if (pos >= t.size()) throw new UnsupportedWireFormatException("Unexpected end of policy");
            return t.get(pos++);
        }

        boolean peek(String s) { return pos < t.size() && !t.get(pos).string && t.get(pos).text.equals(s); }

        void word(String w) throws UnsupportedWireFormatException {
            T x = next();
            if (x.string || !x.text.equals(w)) throw new UnsupportedWireFormatException("Expected '" + w + "' but found '" + x.text + "'");
        }

        String ident() throws UnsupportedWireFormatException {
            T x = next();
            if (x.string || !Character.isLetter(x.text.charAt(0))) throw new UnsupportedWireFormatException("Expected identifier");
            return x.text;
        }

        String str() throws UnsupportedWireFormatException {
            T x = next();
            if (!x.string || x.text.isEmpty()) throw new UnsupportedWireFormatException("Expected non-empty string literal");
            return x.text;
        }

        String entity(String type) throws UnsupportedWireFormatException {
            word(type);
            word("::");
            return str();
        }

        void end() throws UnsupportedWireFormatException {
            if (pos != t.size()) throw new UnsupportedWireFormatException("Multiple policies or trailing tokens are unsupported");
        }
    }
}

