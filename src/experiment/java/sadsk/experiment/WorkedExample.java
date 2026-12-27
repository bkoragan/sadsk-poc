package sadsk.experiment;

import java.math.BigDecimal;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

import sadsk.canonical.Authority;
import sadsk.core.ChainVerifier;
import sadsk.core.EvidenceRecord;
import sadsk.core.SignedEnvelope;
import sadsk.core.Verifier;
import sadsk.core.Verifier.VerificationResult;
import sadsk.experiment.ChainExperiment.Lang;
import sadsk.model.Action;
import sadsk.model.ConstraintEnvelope;
import sadsk.model.DataPermission;

/** The worked example of the paper (Section 1.2, Fig. 1): every artifact, envelope and record, run through the verifier. */
public final class WorkedExample {
    static final String CRM = "https://api.example.com/a";
    static final Instant JAN = Instant.parse("2026-01-01T00:00:00Z");
    static final Instant END = Instant.parse("2026-12-31T00:00:00Z");
    static final Instant MID = Instant.parse("2026-12-20T00:00:00Z");
    static final Instant LAST = Instant.parse("2026-12-08T00:00:00Z");

    static final String OAUTH = "grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Atoken-exchange&subject_token=t0"
            + "&subject_token_type=urn%3Aietf%3Aparams%3Aoauth%3Atoken-type%3Aaccess_token"
            + "&scope=customers.name.read%3Atenant-a%3Asegment-a&resource=https%3A%2F%2Fapi.example.com%2Fa";
    static final String CEDAR = "permit(principal == Agent::\"agent-b\", action == Action::\"read\", resource == Column::\"customers.name\")"
            + " when { context.tenant == \"tenant-a\" && context.segment == \"segment-a\" };";
    static final String SQL = "SELECT name FROM customers WHERE tenant_id='tenant-a' AND segment='segment-a' LIMIT 5";

    public record Step(String name, VerificationResult result) {}

    static Authority root() {
        Set<DataPermission> d = new LinkedHashSet<>();
        for (String c : List.of("id", "name", "email")) d.add(new DataPermission("tenant-a", "segment-a", "customers", c, Action.READ));
        return new Authority(d, 100, BigDecimal.ZERO, Set.of(), Set.of(), Set.of("agent-a", "agent-b"), Set.of(CRM), 2, JAN, END, "support");
    }

    static SignedEnvelope sign(String wire, Authority parent, Integer rows, Set<String> agents, Set<String> audience, Integer depth, Instant until, boolean pay) {
        return SignedEnvelope.sign(new ConstraintEnvelope(SignedEnvelope.sha256(wire), Set.of(EvidenceRecord.sha256(parent)), rows,
                pay ? BigDecimal.ZERO : null, pay ? Set.of() : null, pay ? Set.of() : null, agents, audience, depth, JAN, until, "support"),
                ChainExperiment.KEYS.getPrivate());
    }

    /** The upper branch in order, then the refused variants. */
    public static List<Step> run() {
        List<Step> out = new ArrayList<>();
        Authority root = root();
        ChainVerifier chain = new ChainVerifier(List.of(root));
        Verifier oauth = ChainExperiment.VERIFIERS.get(Lang.OAUTH);
        Verifier cedar = ChainExperiment.VERIFIERS.get(Lang.CEDAR);
        Verifier sql = ChainExperiment.VERIFIERS.get(Lang.SQL);
        // The request names no actor, so its envelope states the agents. Its audience comes from the request.
        VerificationResult h1 = chain.verify(oauth, OAUTH, sign(OAUTH, root, 50, Set.of("agent-a", "agent-b"), null, 1, END, true));
        out.add(new Step("Hop 1: OAuth", h1));
        // The policy names its agent; everything else that the subset cannot state is in the envelope.
        VerificationResult h2 = chain.verify(cedar, CEDAR, sign(CEDAR, h1.normalizedChild(), 10, null, Set.of(CRM), 0, MID, true));
        out.add(new Step("Hop 2: Cedar", h2));
        // The statement states rows and has no payment, object or delegation effect; agent, audience, time and purpose are in the envelope.
        out.add(new Step("Exercise: SQL", chain.verify(sql, SQL, sign(SQL, h2.normalizedChild(), null, Set.of("agent-b"), Set.of(CRM), null, LAST, false))));
        out.add(new Step("Hop 1 without envelope", oauth.verify(OAUTH, root)));
        out.add(new Step("Hop 2 without envelope", cedar.verify(CEDAR, h1.normalizedChild())));
        out.add(new Step("Hop 2, envelope without audience", chain.verify(cedar, CEDAR, sign(CEDAR, h1.normalizedChild(), 10, null, null, 0, MID, true))));
        out.add(new Step("SQL without envelope", sql.verify(SQL, h2.normalizedChild())));
        return out;
    }

    static String text(Authority a) {
        if (a == null) return "no record";
        String cols = String.join(", ", a.dataPermissions().stream().map(p -> p.column() + ":" + p.action() + "@" + p.tenant() + "/" + p.segment()).sorted().toList());
        return "data=[" + cols + "] rows=" + (a.maxRows() == Authority.UNBOUNDED_ROWS ? "unbounded" : a.maxRows()) + " payment=" + a.paymentCap() + " recipients=" + a.paymentRecipients()
                + " objects=" + a.objects() + " agents=" + a.agents() + " audience=" + a.audiences() + " depth=" + a.remainingDepth()
                + " validity=" + a.validFrom() + ".." + a.validUntil() + " purpose=" + a.purpose();
    }

    public static void main(String[] args) throws Exception {
        StringBuilder b = new StringBuilder("Worked example, decision time " + Fixtures.NOW + "\n\nRoot grant\n  " + text(root()) + "\n");
        for (Step s : run()) {
            b.append('\n').append(s.name()).append(": ").append(s.result().decision()).append(' ').append(s.result().evidence().violations())
                    .append("\n  ").append(text(s.result().normalizedChild())).append('\n');
        }
        b.append("\nArtifacts\n  ").append(OAUTH).append("\n  ").append(CEDAR).append("\n  ").append(SQL).append('\n');
        Files.writeString(Path.of(args[0]).resolve("worked_example.txt"), b.toString());
        System.out.println(b);
    }
}
