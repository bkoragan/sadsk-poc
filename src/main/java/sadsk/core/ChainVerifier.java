package sadsk.core;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;

import sadsk.canonical.Authority;
import sadsk.model.Decision;

/**
 * Verifies a delegation chain hop by hop without taking parents from the caller. The parents of a
 * hop are looked up by the hashes in its signed envelope, among the trusted root grants and the
 * hops this instance has already permitted. A hop whose envelope names an unknown parent is
 * INDETERMINATE. This enforces the premise of the chain theorem that every parent is a root or the
 * normalized record of an earlier permitted hop. Not thread-safe.
 */
public final class ChainVerifier {
    private final Map<String, Authority> known = new HashMap<>();

    public ChainVerifier(List<Authority> trustedRoots) {
        for (Authority r : trustedRoots) known.put(EvidenceRecord.sha256(r), r);
    }

    /** @param verifier the verifier for the language of this artifact */
    public Verifier.VerificationResult verify(Verifier verifier, String wire, SignedEnvelope signed) {
        Objects.requireNonNull(signed, "signed envelope");
        List<Authority> parents = new ArrayList<>();
        boolean complete = signed.envelope().parentsSha256() != null && !signed.envelope().parentsSha256().isEmpty();
        if (complete) {
            for (String hash : signed.envelope().parentsSha256()) {
                Authority p = known.get(hash);
                if (p == null) complete = false; else parents.add(p);
            }
        }
        if (!complete) return verifier.unresolvedParents(wire, signed, parents);
        Verifier.VerificationResult r = verifier.verifyWithEnvelope(wire, signed, parents.get(0),
                parents.subList(1, parents.size()).toArray(new Authority[0]));
        if (r.decision() == Decision.PERMIT) known.put(EvidenceRecord.sha256(r.normalizedChild()), r.normalizedChild());
        return r;
    }
}
