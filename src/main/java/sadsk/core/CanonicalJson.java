package sadsk.core;

import java.math.BigDecimal;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collection;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;

import sadsk.canonical.Authority;
import sadsk.model.DataPermission;

/**
 * Deterministic JSON following the RFC 8785 (JCS) rules needed here: members sorted by key, no
 * insignificant whitespace, minimal string escaping. Decimals are emitted as normalized strings so
 * that 100.00 and 100 fingerprint identically; instants as ISO-8601 strings.
 */
public final class CanonicalJson {
    private CanonicalJson() {}

    public static String write(Object value) {
        StringBuilder sb = new StringBuilder();
        write(sb, value);
        return sb.toString();
    }

    private static void write(StringBuilder sb, Object v) {
        if (v == null) sb.append("null");
        else if (v instanceof String s) string(sb, s);
        else if (v instanceof Boolean b) sb.append(b);
        else if (v instanceof Integer || v instanceof Long) sb.append(v);
        else if (v instanceof BigDecimal d) string(sb, decimal(d));
        else if (v instanceof Instant i) string(sb, i.toString());
        else if (v instanceof Enum<?> e) string(sb, e.name());
        else if (v instanceof Map<?, ?> m) {
            TreeMap<String, Object> sorted = new TreeMap<>();
            m.forEach((k, val) -> sorted.put(String.valueOf(k), val));
            sb.append('{');
            boolean first = true;
            for (var e : sorted.entrySet()) {
                if (!first) sb.append(',');
                first = false;
                string(sb, e.getKey());
                sb.append(':');
                write(sb, e.getValue());
            }
            sb.append('}');
        } else if (v instanceof Collection<?> c) {
            sb.append('[');
            boolean first = true;
            for (Object o : c) {
                if (!first) sb.append(',');
                first = false;
                write(sb, o);
            }
            sb.append(']');
        } else throw new IllegalArgumentException("Unsupported JSON type: " + v.getClass());
    }

    public static String decimal(BigDecimal d) {
        BigDecimal s = d.stripTrailingZeros();
        return (s.scale() < 0 ? s.setScale(0) : s).toPlainString();
    }

    private static void string(StringBuilder sb, String s) {
        sb.append('"');
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            switch (c) {
                case '"' -> sb.append("\\\"");
                case '\\' -> sb.append("\\\\");
                case '\b' -> sb.append("\\b");
                case '\f' -> sb.append("\\f");
                case '\n' -> sb.append("\\n");
                case '\r' -> sb.append("\\r");
                case '\t' -> sb.append("\\t");
                default -> {
                    if (c < 0x20) sb.append(String.format("\\u%04x", (int) c));
                    else sb.append(c);
                }
            }
        }
        sb.append('"');
    }

    /** Canonical, set-order-independent representation of an authority record. */
    public static Map<String, Object> authority(Authority a) {
        List<List<String>> data = new ArrayList<>();
        for (DataPermission p : a.dataPermissions()) {
            data.add(List.of(p.tenant(), p.segment(), p.table(), p.column(), p.action().name()));
        }
        data.sort((x, y) -> String.join("\u0000", x).compareTo(String.join("\u0000", y)));
        Map<String, Object> m = new TreeMap<>();
        m.put("data", data);
        m.put("maxRows", a.maxRows());
        m.put("paymentCap", a.paymentCap());
        m.put("paymentRecipients", sorted(a.paymentRecipients()));
        m.put("objects", sorted(a.objects()));
        m.put("agents", sorted(a.agents()));
        m.put("audiences", sorted(a.audiences()));
        m.put("remainingDepth", a.remainingDepth());
        m.put("validFrom", a.validFrom());
        m.put("validUntil", a.validUntil());
        m.put("purpose", a.purpose());
        return m;
    }

    private static List<String> sorted(Collection<String> c) {
        List<String> l = new ArrayList<>(c);
        l.sort(null);
        return l;
    }
}

