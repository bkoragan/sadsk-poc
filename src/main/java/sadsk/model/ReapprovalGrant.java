package sadsk.model;

import java.math.BigDecimal;
import java.time.Instant;
import java.util.Objects;

/**
 * Recorded organizational approval for a REAPPROVAL outcome (draft section 4.3).
 * approverSubject must be the authenticated subject of the approver (e.g. RFC 9068 "sub" of a
 * verified access token). Approver authentication is a deployment premise; this record binds the
 * identity, role, approved amount and expiry into the evidence record.
 */
public record ReapprovalGrant(String grantId, String approverSubject, String approverRole,
                              BigDecimal approvedPaymentCap, Instant expiresAt) {
    public ReapprovalGrant {
        Objects.requireNonNull(grantId, "grantId");
        Objects.requireNonNull(approverSubject, "approverSubject");
        Objects.requireNonNull(approverRole, "approverRole");
        Objects.requireNonNull(approvedPaymentCap, "approvedPaymentCap");
        Objects.requireNonNull(expiresAt, "expiresAt");
        if (grantId.isBlank() || approverSubject.isBlank() || approverRole.isBlank()) {
            throw new IllegalArgumentException("grant id, approver identity and role are required");
        }
    }
}

