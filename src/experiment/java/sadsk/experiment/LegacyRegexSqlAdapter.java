package sadsk.experiment;

import java.util.LinkedHashSet;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import sadsk.canonical.Authority;
import sadsk.model.Action;
import sadsk.model.ConstraintEnvelope;
import sadsk.model.DataPermission;
import sadsk.wire.AuthorityAdapter;
import sadsk.wire.UnsupportedWireFormatException;

/**
 * Baseline L: the v1 regex SQL adapter from the first draft, preserved verbatim in behaviour
 * (substring tenant/segment regexes, keyword deny-list, first-SET-column capture, LIMIT inherited
 * from the parent). Used only as a measured baseline in the wire experiment.
 */
public final class LegacyRegexSqlAdapter implements AuthorityAdapter {
    private static final Pattern SELECT = Pattern.compile("(?is)^\\s*SELECT\\s+(.+?)\\s+FROM\\s+([a-zA-Z0-9_]+)\\b(.*)$");
    private static final Pattern UPDATE = Pattern.compile("(?is)^\\s*UPDATE\\s+([a-zA-Z0-9_]+)\\b(.*)$");
    private static final Pattern DELETE = Pattern.compile("(?is)^\\s*DELETE\\s+FROM\\s+([a-zA-Z0-9_]+)\\b(.*)$");

    private final Map<String, Set<String>> tableColumns;

    private final Authority parent;

    /** The legacy behaviour inherits unstated bounds from the parent, so this baseline is built per parent. */
    public LegacyRegexSqlAdapter(Map<String, Set<String>> tableColumns, Authority parent) {
        this.parent = parent;
        this.tableColumns = tableColumns;
    }

    @Override public String name() { return "sql-read-write-v1-legacy"; }
    @Override public String grammarVersion() { return "1"; }

    @Override
    public Authority normalize(String wire, ConstraintEnvelope envelope) throws UnsupportedWireFormatException {
        String lower = wire.toLowerCase(Locale.ROOT);
        if (wire.indexOf(';') >= 0 || lower.matches("(?s).*\\b(comment|join|union|with|subquery|window|call|execute)\\b.*")) {
            throw new UnsupportedWireFormatException("Unsupported SQL construct");
        }
        Matcher m;
        Action action;
        String table;
        String tail;
        String projection = null;
        if ((m = SELECT.matcher(wire)).matches()) {
            action = Action.READ; projection = m.group(1); table = m.group(2); tail = m.group(3);
        } else if ((m = UPDATE.matcher(wire)).matches()) {
            action = Action.WRITE; table = m.group(1); tail = m.group(2);
        } else if ((m = DELETE.matcher(wire)).matches()) {
            action = Action.DELETE; table = m.group(1); tail = m.group(2);
        } else {
            throw new UnsupportedWireFormatException("Only simple SELECT, UPDATE, and DELETE statements are supported");
        }
        Set<String> columns = new LinkedHashSet<>();
        if (action == Action.READ && "*".equals(projection.trim())) {
            Set<String> known = tableColumns.get(table.toLowerCase(Locale.ROOT));
            if (known == null) throw new UnsupportedWireFormatException("Unknown table: " + table);
            columns.addAll(known);
        } else if (action == Action.READ) {
            for (String column : projection.split(",")) {
                String name = column.trim().toLowerCase(Locale.ROOT);
                if (name.isBlank()) throw new UnsupportedWireFormatException("Empty SELECT column");
                if (!name.matches("[a-zA-Z0-9_]+")) throw new UnsupportedWireFormatException("Unsupported column expression");
                columns.add(name);
            }
        } else {
            Matcher set = Pattern.compile("(?is)^\\s*SET\\s+([a-zA-Z0-9_]+)").matcher(tail);
            if (action == Action.WRITE && set.find()) columns.add(set.group(1).toLowerCase(Locale.ROOT));
            if (action == Action.DELETE) columns.add("*");
        }
        String tenant = "*";
        String segment = "*";
        Matcher t = Pattern.compile("(?i)tenant[_ ]?id\\s*=\\s*['\"]?([a-zA-Z0-9_-]+)").matcher(tail);
        if (t.find()) tenant = t.group(1);
        Matcher s = Pattern.compile("(?i)segment\\s*=\\s*['\"]?([a-zA-Z0-9_-]+)").matcher(tail);
        if (s.find()) segment = s.group(1);
        Set<DataPermission> permissions = new LinkedHashSet<>();
        for (String column : columns) permissions.add(new DataPermission(tenant, segment, table.toLowerCase(Locale.ROOT), column, action));
        int maxRows = parent.maxRows();
        Matcher limit = Pattern.compile("(?i)\\bLIMIT\\s+(\\d+)").matcher(tail);
        if (limit.find()) maxRows = Math.min(maxRows, Integer.parseInt(limit.group(1)));
        return parent.toBuilder().dataPermissions(permissions).maxRows(maxRows).build();
    }
}

