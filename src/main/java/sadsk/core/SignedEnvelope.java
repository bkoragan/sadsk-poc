package sadsk.core;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Signature;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.TreeMap;

import sadsk.model.ConstraintEnvelope;

/** A {@link ConstraintEnvelope} with an Ed25519 signature over its canonical JSON. */
public record SignedEnvelope(ConstraintEnvelope envelope, String signature) {
    public SignedEnvelope {
        Objects.requireNonNull(envelope, "envelope");
        Objects.requireNonNull(signature, "signature");
    }

    public static SignedEnvelope sign(ConstraintEnvelope envelope, PrivateKey key) {
        try {
            Signature s = Signature.getInstance("Ed25519");
            s.initSign(key);
            s.update(canonicalJson(envelope).getBytes(StandardCharsets.UTF_8));
            return new SignedEnvelope(envelope, Base64.getUrlEncoder().withoutPadding().encodeToString(s.sign()));
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    /** True iff the signature is valid under key and the envelope is bound to exactly this artifact. */
    public boolean authenticates(String wire, PublicKey key) {
        if (key == null || wire == null || !envelope.artifactSha256().equals(sha256(wire))) return false;
        try {
            Signature s = Signature.getInstance("Ed25519");
            s.initVerify(key);
            s.update(canonicalJson(envelope).getBytes(StandardCharsets.UTF_8));
            return s.verify(Base64.getUrlDecoder().decode(signature));
        } catch (GeneralSecurityException | IllegalArgumentException e) {
            return false;
        }
    }

    public String envelopeSha256() { return sha256(canonicalJson(envelope)); }

    public static String sha256(String text) {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256")
                    .digest(text.getBytes(StandardCharsets.UTF_8)));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    static String canonicalJson(ConstraintEnvelope e) {
        Map<String, Object> m = new TreeMap<>();
        m.put("artifactSha256", e.artifactSha256());
        m.put("parentsSha256", sorted(e.parentsSha256()));
        m.put("maxRows", e.maxRows());
        m.put("paymentCap", e.paymentCap());
        m.put("paymentRecipients", sorted(e.paymentRecipients()));
        m.put("objects", sorted(e.objects()));
        m.put("agents", sorted(e.agents()));
        m.put("audiences", sorted(e.audiences()));
        m.put("remainingDepth", e.remainingDepth());
        m.put("validFrom", e.validFrom());
        m.put("validUntil", e.validUntil());
        m.put("purpose", e.purpose());
        return CanonicalJson.write(m);
    }

    private static List<String> sorted(Set<String> v) {
        if (v == null) return null;
        List<String> l = new ArrayList<>(v);
        l.sort(null);
        return l;
    }
}
