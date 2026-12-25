package sadsk.model;

import java.math.BigDecimal;
import java.time.Instant;
import java.util.LinkedHashSet;
import java.util.Objects;
import java.util.Set;

/**
 * Bounds that a wire artifact cannot express itself. The issuer of the hop states them explicitly
 * and signs them together with the SHA-256 of the exact artifact bytes; the enforcement point must
 * apply them when the artifact is used. A null field means "not constrained": normalization then
 * uses the unbounded value for that dimension, never the parent's value.
 *
 * <p>{@code parentsSha256} names the complete set of authorities the hop was derived from, by the
 * SHA-256 of their canonical records. The verifier permits only against exactly that set, so a
 * caller can neither leave out a narrower parent nor present a wider one. Null means that the
 * issuer named no parents; such a hop is never permitted.</p>
 */
public record ConstraintEnvelope(
        String artifactSha256,
        Set<String> parentsSha256,
        Integer maxRows,
        BigDecimal paymentCap,
        Set<String> paymentRecipients,
        Set<String> objects,
        Set<String> agents,
        Set<String> audiences,
        Integer remainingDepth,
        Instant validFrom,
        Instant validUntil,
        String purpose
) {
    public ConstraintEnvelope {
        Objects.requireNonNull(artifactSha256, "artifactSha256");
        parentsSha256 = copy(parentsSha256);
        paymentRecipients = copy(paymentRecipients);
        objects = copy(objects);
        agents = copy(agents);
        audiences = copy(audiences);
    }

    /** No constraints: every dimension the artifact does not express is unbounded. */
    public static ConstraintEnvelope none(String artifactSha256) {
        return new ConstraintEnvelope(artifactSha256, null, null, null, null, null, null, null, null, null, null, null);
    }

    private static Set<String> copy(Set<String> v) {
        return v == null ? null : java.util.Collections.unmodifiableSet(new LinkedHashSet<>(v));
    }
}
