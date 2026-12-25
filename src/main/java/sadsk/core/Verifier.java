package sadsk.core;

import java.math.BigDecimal;
import java.security.PublicKey;
import java.time.Clock;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Objects;
import java.util.Set;
import java.util.UUID;

import sadsk.canonical.Authority;
import sadsk.canonical.Violation;
import sadsk.model.ConstraintEnvelope;
import sadsk.model.Decision;
import sadsk.model.ReapprovalGrant;
import sadsk.wire.AuthorityAdapter;
import sadsk.wire.UnsupportedWireFormatException;

/**
 * SADSK verifier (draft section 5). Evaluation order:
 * <ol>
 *   <li>normalize; unsupported input is INDETERMINATE and never reaches containment;</li>
 *   <li>require that the parents presented are exactly those named in the signed envelope;</li>
 *   <li>compare the child with every fan-in parent and union violated dimensions;</li>
 *   <li>PERMIT if none; REAPPROVAL if the only violation is PAYMENT_AMOUNT and the child cap is
 *       within the organizational cap; DENY otherwise.</li>
 * </ol>
 * REAPPROVAL is not a grant: {@link #reapprove} converts it to PERMIT only with a recorded approval
 * whose identity, role, amount and expiry are bound into the evidence record.
 */
public final class Verifier {
    private final AuthorityAdapter adapter;
    private final BigDecimal organizationPaymentCap;
    private final String policyVersion;
    private final Clock clock;
    private final PublicKey envelopeKey;
    /** Null: the envelope's bounds are taken as enforced (trust premise). Otherwise only these dimensions are. */
    private final Set<Violation> enforceable;

    /** Verifier that trusts no envelope issuer; any supplied envelope is INDETERMINATE. */
    public Verifier(AuthorityAdapter adapter, BigDecimal organizationPaymentCap, String policyVersion, Clock clock) {
        this(adapter, organizationPaymentCap, policyVersion, clock, null);
    }

    public Verifier(AuthorityAdapter adapter, BigDecimal organizationPaymentCap, String policyVersion, Clock clock,
                    PublicKey envelopeKey) {
        this(adapter, organizationPaymentCap, policyVersion, clock, envelopeKey, null);
    }

    /**
     * @param enforceable the dimensions that the enforcement point behind this verifier can bound. A
     *                    bound that the envelope states in any other dimension is ignored, because
     *                    nobody would apply it. The child is the artifact's own record, narrowed by the rest.
     */
    public Verifier(AuthorityAdapter adapter, BigDecimal organizationPaymentCap, String policyVersion, Clock clock,
                    PublicKey envelopeKey, Set<Violation> enforceable) {
        this.enforceable = enforceable == null ? null : Set.copyOf(enforceable);
        this.envelopeKey = envelopeKey;
        this.adapter = Objects.requireNonNull(adapter);
        this.organizationPaymentCap = Objects.requireNonNull(organizationPaymentCap);
        this.policyVersion = Objects.requireNonNull(policyVersion);
        this.clock = Objects.requireNonNull(clock);
    }

    /**
     * Verify a wire artifact that carries no envelope. Dimensions it cannot express are unbounded,
     * and nothing binds the artifact to the parents presented, so the result is DENY or INDETERMINATE.
     */
    public VerificationResult verify(String wire, Authority parent, Authority... extraParents) {
        return verifyWire(wire, null, parents(parent, extraParents));
    }

    /**
     * Verify a wire artifact together with a signed envelope. An envelope that is not signed by the
     * trusted issuer, or is bound to a different artifact, makes the decision INDETERMINATE.
     */
    public VerificationResult verifyWithEnvelope(String wire, SignedEnvelope signed, Authority parent, Authority... extraParents) {
        Objects.requireNonNull(signed, "signed envelope");
        return verifyWire(wire, signed, parents(parent, extraParents));
    }

    private VerificationResult verifyWire(String wire, SignedEnvelope signed, List<Authority> parents) {
        String artifactSha256 = wire == null ? null : SignedEnvelope.sha256(wire);
        String envelopeSha256 = signed == null ? null : signed.envelopeSha256();
        if (signed != null) {
            if (!signed.authenticates(wire, envelopeKey)) {
                return indeterminate(parents, artifactSha256, envelopeSha256, "Envelope is not authentic for this artifact");
            }
            Set<String> named = signed.envelope().parentsSha256();
            if (named != null && !named.equals(fingerprints(parents))) {
                return indeterminate(parents, artifactSha256, envelopeSha256, "Parents presented are not those named in the envelope");
            }
        }
        Authority child;
        try {
            // Adapters never see a parent, so the child cannot depend on parent order or values.
            boolean narrow = signed != null && enforceable != null;
            child = adapter.normalize(wire, signed == null || narrow ? ConstraintEnvelope.none("") : signed.envelope());
            if (narrow) child = Coverage.enforce(child, signed.envelope(), enforceable);
        } catch (UnsupportedWireFormatException unsupported) {
            return indeterminate(parents, artifactSha256, envelopeSha256, unsupported.getMessage());
        } catch (RuntimeException unexpected) {
            return indeterminate(parents, artifactSha256, envelopeSha256, "Adapter failure: " + unexpected);
        }
        VerificationResult r = decide(child, adapter.delegationHop(), parents, artifactSha256, envelopeSha256);
        // A violation against one presented parent stands whatever the others are; its absence does not.
        if (r.decision() != Decision.DENY && (signed == null || signed.envelope().parentsSha256() == null)) {
            return indeterminate(parents, artifactSha256, envelopeSha256, "No signed statement names the parents of this artifact");
        }
        return r;
    }

    /** The envelope names a parent that is neither a trusted root nor an earlier permitted hop. */
    VerificationResult unresolvedParents(String wire, SignedEnvelope signed, List<Authority> resolved) {
        return indeterminate(resolved, wire == null ? null : SignedEnvelope.sha256(wire), signed.envelopeSha256(),
                "Envelope names no parents, or a parent that is not known to be verified");
    }

    private static Set<String> fingerprints(List<Authority> parents) {
        Set<String> s = new LinkedHashSet<>();
        for (Authority p : parents) s.add(EvidenceRecord.sha256(p));
        return s;
    }

    private VerificationResult indeterminate(List<Authority> parents, String artifactSha256, String envelopeSha256, String why) {
        return new VerificationResult(Decision.INDETERMINATE, null,
                evidence(Decision.INDETERMINATE, Set.of(), parents, null, artifactSha256, envelopeSha256, null), why);
    }

    /** Verify an already-canonical child whose parents the caller itself vouches for; no envelope is checked. */
    public VerificationResult verifyCanonical(Authority child, boolean delegationHop, Authority parent, Authority... extraParents) {
        return decide(Objects.requireNonNull(child), delegationHop, parents(parent, extraParents), null, null);
    }

    private VerificationResult decide(Authority child, boolean delegationHop, List<Authority> parents,
                                      String artifactSha256, String envelopeSha256) {
        Set<Violation> violations = new LinkedHashSet<>();
        for (Authority p : parents) violations.addAll(violatedDimensions(child, p, delegationHop));

        Decision decision;
        if (violations.isEmpty()) decision = Decision.PERMIT;
        else if (violations.equals(Set.of(Violation.PAYMENT_AMOUNT))
                && child.paymentCap().compareTo(organizationPaymentCap) <= 0) decision = Decision.REAPPROVAL;
        else decision = Decision.DENY;

        return new VerificationResult(decision, child, evidence(decision, violations, parents, child, artifactSha256, envelopeSha256, null), null);
    }

    /**
     * Convert a REAPPROVAL result into PERMIT using a recorded approval. The approval must cover the
     * child payment cap, stay within the organizational cap, and be unexpired; otherwise DENY.
     * Approver authentication and revocation propagation are deployment premises.
     */
    public VerificationResult reapprove(VerificationResult pending, ReapprovalGrant grant, boolean delegationHop,
                                        Authority parent, Authority... extraParents) {
        Objects.requireNonNull(grant, "grant");
        if (pending.decision() != Decision.REAPPROVAL) throw new IllegalStateException("Only REAPPROVAL results can be approved");
        Authority child = pending.normalizedChild();
        List<Authority> parents = parents(parent, extraParents);
        if (!Set.copyOf(pending.evidence().parentCanonicalSha256()).equals(fingerprints(parents))) {
            throw new IllegalArgumentException("Parents differ from those of the pending decision");
        }
        Set<Violation> recheck = new LinkedHashSet<>();
        for (Authority p : parents) recheck.addAll(violatedDimensions(child, p, delegationHop));
        Instant now = clock.instant();
        boolean ok = recheck.equals(Set.of(Violation.PAYMENT_AMOUNT))
                && grant.approvedPaymentCap().compareTo(child.paymentCap()) >= 0
                && grant.approvedPaymentCap().compareTo(organizationPaymentCap) <= 0
                && now.isBefore(grant.expiresAt());
        Decision d = ok ? Decision.PERMIT : Decision.DENY;
        return new VerificationResult(d, child, evidence(d, recheck, parents, child, pending.evidence().artifactSha256(),
                pending.evidence().envelopeSha256(), grant),
                ok ? "Approved by " + grant.approverSubject() : "Reapproval grant does not cover the request");
    }

    /** Violated canonical dimensions of child relative to one parent. */
    public Set<Violation> violatedDimensions(Authority child, Authority parent, boolean delegationHop) {
        Set<Violation> v = new LinkedHashSet<>();
        for (var c : child.dataPermissions()) {
            boolean matches = parent.dataPermissions().stream().anyMatch(p ->
                    covers(p.tenant(), c.tenant()) && covers(p.segment(), c.segment())
                            && p.table().equals(c.table()) && covers(p.column(), c.column())
                            && p.action() == c.action());
            if (!matches) { v.add(Violation.DATA); break; }
        }
        if (child.maxRows() > parent.maxRows()) v.add(Violation.MAX_ROWS);
        if (child.paymentCap().compareTo(parent.paymentCap()) > 0) v.add(Violation.PAYMENT_AMOUNT);
        if (!coversAll(parent.paymentRecipients(), child.paymentRecipients())) v.add(Violation.PAYMENT_RECIPIENTS);
        if (!coversAll(parent.objects(), child.objects())) v.add(Violation.OBJECTS);
        if (!coversAll(parent.agents(), child.agents())) v.add(Violation.AGENTS);
        if (!coversAll(parent.audiences(), child.audiences())) v.add(Violation.AUDIENCE);
        boolean depthOk = child.remainingDepth() >= 0 && (delegationHop
                ? child.remainingDepth() < parent.remainingDepth()
                : child.remainingDepth() <= parent.remainingDepth());
        if (!depthOk) v.add(Violation.DEPTH);
        Instant now = clock.instant();
        if (child.validFrom().isBefore(parent.validFrom())
                || child.validUntil().isAfter(parent.validUntil())
                || !child.validFrom().isBefore(child.validUntil())
                || now.isBefore(child.validFrom())
                || !now.isBefore(child.validUntil())
                || !now.isBefore(parent.validUntil())) v.add(Violation.VALIDITY);
        if (!covers(parent.purpose(), child.purpose())) v.add(Violation.PURPOSE);
        return v;
    }

    /** Exact match, or the parent holds the explicit wildcard. A child wildcard is covered only by a parent wildcard. */
    private static boolean covers(String parentValue, String childValue) {
        return "*".equals(parentValue) || parentValue.equals(childValue);
    }

    /** Subset, or the parent set holds the explicit wildcard. A child wildcard needs a parent wildcard. */
    private static boolean coversAll(Set<String> parentValues, Set<String> childValues) {
        return parentValues.contains(Authority.ANY) || parentValues.containsAll(childValues);
    }

    private static List<Authority> parents(Authority parent, Authority[] extra) {
        List<Authority> l = new ArrayList<>();
        l.add(Objects.requireNonNull(parent, "parent"));
        for (Authority a : extra) l.add(Objects.requireNonNull(a, "parent"));
        return l;
    }

    private EvidenceRecord evidence(Decision decision, Set<Violation> violations, List<Authority> parents,
                                    Authority child, String artifactSha256, String envelopeSha256, ReapprovalGrant grant) {
        List<String> fps = new ArrayList<>();
        for (Authority p : parents) fps.add(EvidenceRecord.sha256(p));
        return new EvidenceRecord(UUID.randomUUID().toString(), clock.instant(), adapter.name(),
                adapter.grammarVersion(), policyVersion, artifactSha256, decision, new ArrayList<>(violations), fps,
                child == null ? null : EvidenceRecord.sha256(child), envelopeSha256, grant);
    }

    public record VerificationResult(Decision decision, Authority normalizedChild, EvidenceRecord evidence, String explanation) {}
}

