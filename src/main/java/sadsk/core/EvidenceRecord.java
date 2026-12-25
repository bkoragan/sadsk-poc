package sadsk.core;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Signature;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import sadsk.canonical.Authority;
import sadsk.canonical.Violation;
import sadsk.model.Decision;
import sadsk.model.ReapprovalGrant;

/**
 * Audit evidence for one decision (draft section 6). Canonical form is RFC 8785-style JSON;
 * fingerprints are SHA-256 over canonical authority JSON and are independent of set order.
 * Records can be signed with Ed25519 (RFC 8032) to authenticate the decision point. Evidence does
 * not prove source-policy authenticity; that remains a deployment premise.
 */
public record EvidenceRecord(
        String decisionId,
        Instant decidedAt,
        String adapterName,
        String adapterGrammarVersion,
        String policyVersion,
        String artifactSha256,
        Decision decision,
        List<Violation> violations,
        List<String> parentCanonicalSha256,
        String childCanonicalSha256,
        String envelopeSha256,
        ReapprovalGrant reapproval
) {
    public EvidenceRecord {
        violations = violations.stream().sorted().toList();
        parentCanonicalSha256 = parentCanonicalSha256.stream().sorted().toList();
    }

    public static String sha256(Authority authority) {
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256")
                    .digest(CanonicalJson.write(CanonicalJson.authority(authority)).getBytes(StandardCharsets.UTF_8));
            return HexFormat.of().formatHex(digest);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    public String canonicalJson() {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("decisionId", decisionId);
        m.put("decidedAt", decidedAt);
        m.put("adapter", adapterName);
        m.put("adapterGrammarVersion", adapterGrammarVersion);
        m.put("policyVersion", policyVersion);
        m.put("artifactSha256", artifactSha256);
        m.put("decision", decision);
        m.put("violations", new ArrayList<>(violations));
        m.put("parentSha256", parentCanonicalSha256);
        m.put("childSha256", childCanonicalSha256);
        m.put("envelopeSha256", envelopeSha256);
        if (reapproval != null) {
            Map<String, Object> r = new LinkedHashMap<>();
            r.put("grantId", reapproval.grantId());
            r.put("approverSubject", reapproval.approverSubject());
            r.put("approverRole", reapproval.approverRole());
            r.put("approvedPaymentCap", reapproval.approvedPaymentCap());
            r.put("expiresAt", reapproval.expiresAt());
            m.put("reapproval", r);
        } else {
            m.put("reapproval", null);
        }
        return CanonicalJson.write(m);
    }

    /** Ed25519 signature over the canonical JSON, base64url without padding. */
    public String sign(PrivateKey key) {
        try {
            Signature s = Signature.getInstance("Ed25519");
            s.initSign(key);
            s.update(canonicalJson().getBytes(StandardCharsets.UTF_8));
            return Base64.getUrlEncoder().withoutPadding().encodeToString(s.sign());
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    public boolean verifySignature(PublicKey key, String signature) {
        try {
            Signature s = Signature.getInstance("Ed25519");
            s.initVerify(key);
            s.update(canonicalJson().getBytes(StandardCharsets.UTF_8));
            return s.verify(Base64.getUrlDecoder().decode(signature));
        } catch (GeneralSecurityException | IllegalArgumentException e) {
            return false;
        }
    }
}

