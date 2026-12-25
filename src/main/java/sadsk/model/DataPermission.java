package sadsk.model;

public record DataPermission(
        String tenant,
        String segment,
        String table,
        String column,
        Action action
) {
    public DataPermission {
        if (tenant == null || tenant.isBlank()) throw new IllegalArgumentException("tenant required");
        if (segment == null || segment.isBlank()) throw new IllegalArgumentException("segment required");
        if (table == null || table.isBlank()) throw new IllegalArgumentException("table required");
        if (column == null || column.isBlank()) throw new IllegalArgumentException("column required");
    }
}

