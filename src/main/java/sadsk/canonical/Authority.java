package sadsk.canonical;

import java.math.BigDecimal;
import java.time.Instant;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.Objects;
import java.util.Set;

import sadsk.model.ConstraintEnvelope;
import sadsk.model.DataPermission;

/**
 * Canonical authority record. maxRows == UNBOUNDED_ROWS denotes an unbounded or unknown row
 * effect and is never contained in a bounded parent. audiences carries RFC 8693 audience /
 * RFC 8707 resource values. remainingDepth is consumed by one on every delegation hop.
 */
public final class Authority {
    public static final int UNBOUNDED_ROWS = Integer.MAX_VALUE;

    /** Top element of the payment order: larger than any real cap. */
    public static final BigDecimal UNBOUNDED_PAYMENT = new BigDecimal("1E+60");
    public static final int UNBOUNDED_DEPTH = Integer.MAX_VALUE;
    /** Top element of every set-valued dimension and of purpose. */
    public static final String ANY = "*";

    private final Set<DataPermission> dataPermissions;
    private final int maxRows;
    private final BigDecimal paymentCap;
    private final Set<String> paymentRecipients;
    private final Set<String> objects;
    private final Set<String> agents;
    private final Set<String> audiences;
    private final int remainingDepth;
    private final Instant validFrom;
    private final Instant validUntil;
    private final String purpose;

    public Authority(Set<DataPermission> dataPermissions, int maxRows, BigDecimal paymentCap,
                     Set<String> paymentRecipients, Set<String> objects, Set<String> agents,
                     Set<String> audiences, int remainingDepth, Instant validFrom,
                     Instant validUntil, String purpose) {
        this.dataPermissions = copy(dataPermissions);
        this.maxRows = maxRows;
        this.paymentCap = Objects.requireNonNull(paymentCap, "paymentCap");
        this.paymentRecipients = copy(paymentRecipients);
        this.objects = copy(objects);
        this.agents = copy(agents);
        this.audiences = copy(audiences);
        this.remainingDepth = remainingDepth;
        this.validFrom = Objects.requireNonNull(validFrom, "validFrom");
        this.validUntil = Objects.requireNonNull(validUntil, "validUntil");
        this.purpose = Objects.requireNonNull(purpose, "purpose");
    }

    private static <T> Set<T> copy(Set<T> v) {
        return Collections.unmodifiableSet(new LinkedHashSet<>(Objects.requireNonNull(v)));
    }

    /**
     * Authority with the given data permissions and every other dimension taken from the envelope,
     * or unbounded where the envelope is silent. Never reads a parent.
     */
    public static Builder constrainedBy(Set<DataPermission> data, ConstraintEnvelope e) {
        Set<String> any = Set.of(ANY);
        return new Authority(data,
                e.maxRows() == null ? UNBOUNDED_ROWS : e.maxRows(),
                e.paymentCap() == null ? UNBOUNDED_PAYMENT : e.paymentCap(),
                e.paymentRecipients() == null ? any : e.paymentRecipients(),
                e.objects() == null ? any : e.objects(),
                e.agents() == null ? any : e.agents(),
                e.audiences() == null ? any : e.audiences(),
                e.remainingDepth() == null ? UNBOUNDED_DEPTH : e.remainingDepth(),
                e.validFrom() == null ? Instant.MIN : e.validFrom(),
                e.validUntil() == null ? Instant.MAX : e.validUntil(),
                e.purpose() == null ? ANY : e.purpose()).toBuilder();
    }

    public Builder toBuilder() { return new Builder(this); }

    /** Child authority for one delegation hop: all fields inherited, depth consumed by one. */
    public Builder delegatedHop() { return toBuilder().remainingDepth(remainingDepth - 1); }

    public Set<DataPermission> dataPermissions() { return dataPermissions; }
    public int maxRows() { return maxRows; }
    public BigDecimal paymentCap() { return paymentCap; }
    public Set<String> paymentRecipients() { return paymentRecipients; }
    public Set<String> objects() { return objects; }
    public Set<String> agents() { return agents; }
    public Set<String> audiences() { return audiences; }
    public int remainingDepth() { return remainingDepth; }
    public Instant validFrom() { return validFrom; }
    public Instant validUntil() { return validUntil; }
    public String purpose() { return purpose; }

    public static final class Builder {
        private Set<DataPermission> dataPermissions;
        private int maxRows;
        private BigDecimal paymentCap;
        private Set<String> paymentRecipients;
        private Set<String> objects;
        private Set<String> agents;
        private Set<String> audiences;
        private int remainingDepth;
        private Instant validFrom;
        private Instant validUntil;
        private String purpose;

        private Builder(Authority a) {
            dataPermissions = a.dataPermissions; maxRows = a.maxRows; paymentCap = a.paymentCap;
            paymentRecipients = a.paymentRecipients; objects = a.objects; agents = a.agents;
            audiences = a.audiences; remainingDepth = a.remainingDepth; validFrom = a.validFrom;
            validUntil = a.validUntil; purpose = a.purpose;
        }

        public Builder dataPermissions(Set<DataPermission> v) { dataPermissions = v; return this; }
        public Builder maxRows(int v) { maxRows = v; return this; }
        public Builder paymentCap(BigDecimal v) { paymentCap = v; return this; }
        public Builder paymentRecipients(Set<String> v) { paymentRecipients = v; return this; }
        public Builder objects(Set<String> v) { objects = v; return this; }
        public Builder agents(Set<String> v) { agents = v; return this; }
        public Builder audiences(Set<String> v) { audiences = v; return this; }
        public Builder remainingDepth(int v) { remainingDepth = v; return this; }
        public Builder validFrom(Instant v) { validFrom = v; return this; }
        public Builder validUntil(Instant v) { validUntil = v; return this; }
        public Builder purpose(String v) { purpose = v; return this; }

        public Authority build() {
            return new Authority(dataPermissions, maxRows, paymentCap, paymentRecipients, objects,
                    agents, audiences, remainingDepth, validFrom, validUntil, purpose);
        }
    }
}

