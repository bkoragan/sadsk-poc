package sadsk.experiment;

import java.math.BigDecimal;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.LinkedHashSet;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.function.Function;

import sadsk.canonical.Authority;
import sadsk.core.EvidenceRecord;
import sadsk.core.SignedEnvelope;
import sadsk.model.Action;
import sadsk.model.ConstraintEnvelope;
import sadsk.model.DataPermission;

/** Administrator-approved metadata and parent grants shared by tests and the wire experiment. */
public final class Fixtures {
    private Fixtures() {}

    public static final Instant NOW = Instant.parse("2026-12-07T12:00:00Z");
    public static final Clock CLOCK = Clock.fixed(NOW, ZoneOffset.UTC);
    public static final BigDecimal ORG_PAYMENT_CAP = new BigDecimal("500.00");
    public static final String AUDIENCE = "https://api.example.com/customers";
    public static final String POLICY_VERSION = "fixtures-2026-12-07";

    /** Approved schema: table -> columns. */
    public static final Map<String, Set<String>> SCHEMA = Map.of(
            "customers", Set.of("id", "tenant_id", "segment", "name", "email", "ssn"));
    public static final Map<String, String> UNIQUE_KEYS = Map.of("customers", "id");

    /** Parent: READ id/name/email and WRITE email on one tenant/segment, at most 100 rows. */
    public static Authority parent(String tenant, String segment) {
        Set<DataPermission> data = new LinkedHashSet<>();
        for (String c : Set.of("id", "name", "email")) data.add(new DataPermission(tenant, segment, "customers", c, Action.READ));
        data.add(new DataPermission(tenant, segment, "customers", "email", Action.WRITE));
        return new Authority(data, 100, new BigDecimal("100.00"), Set.of("payee-a"), Set.of("report-a"),
                Set.of("agent-a", "agent-b"), Set.of(AUDIENCE), 2,
                Instant.parse("2026-01-01T00:00:00Z"), Instant.parse("2027-01-01T00:00:00Z"), "customer-support");
    }

    /** Test-only issuer key pair, generated per run; signatures never appear in results. */
    public static final KeyPair ENVELOPE_KEYS = newKeys();

    private static KeyPair newKeys() {
        try {
            return KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    /** An envelope that states the given bounds explicitly, one delegation level below them. */
    public static ConstraintEnvelope bounds(String wire, Authority a) {
        return new ConstraintEnvelope(SignedEnvelope.sha256(wire), hashes(a), a.maxRows(), a.paymentCap(), a.paymentRecipients(),
                a.objects(), a.agents(), a.audiences(), a.remainingDepth() - 1, a.validFrom(), a.validUntil(), a.purpose());
    }

    public static Set<String> hashes(Authority... parents) {
        Set<String> s = new LinkedHashSet<>();
        for (Authority p : parents) s.add(EvidenceRecord.sha256(p));
        return s;
    }

    /** An envelope that states the bounds of its only parent. */
    public static SignedEnvelope envelopeFor(String wire, Authority parent) {
        return SignedEnvelope.sign(bounds(wire, parent), ENVELOPE_KEYS.getPrivate());
    }

    /** An envelope that states the given bounds and names the given parents. */
    public static SignedEnvelope envelopeFor(String wire, Authority stated, Authority... parents) {
        ConstraintEnvelope b = bounds(wire, stated);
        return SignedEnvelope.sign(new ConstraintEnvelope(b.artifactSha256(), hashes(parents), b.maxRows(), b.paymentCap(),
                b.paymentRecipients(), b.objects(), b.agents(), b.audiences(), b.remainingDepth(), b.validFrom(), b.validUntil(),
                b.purpose()), ENVELOPE_KEYS.getPrivate());
    }

    public static Authority parent() { return parent("tenant-a", "segment-a"); }

    public static Map<String, Set<DataPermission>> scopeRegistry() {
        return Map.of(
                "customer.name.read", Set.of(new DataPermission("tenant-a", "segment-a", "customers", "name", Action.READ)),
                "customer.email.write", Set.of(new DataPermission("tenant-a", "segment-a", "customers", "email", Action.WRITE)),
                "customer.ssn.read", Set.of(new DataPermission("tenant-a", "segment-a", "customers", "ssn", Action.READ)));
    }

    /** Stand-in for a verified actor_token validator (signature/issuer/audience checks are out of scope). */
    public static Function<String, Optional<String>> actorResolver() {
        return token -> switch (token) {
            case "actor-jwt-b" -> Optional.of("agent-b");
            case "actor-jwt-z" -> Optional.of("agent-z");
            default -> Optional.empty();
        };
    }
}

