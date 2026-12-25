package sadsk.wire;

import java.net.URI;
import java.net.URISyntaxException;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.function.Function;

import sadsk.canonical.Authority;
import sadsk.model.ConstraintEnvelope;
import sadsk.model.DataPermission;

/**
 * Adapter for OAuth 2.0 Token Exchange requests (RFC 8693 section 2.1) encoded as
 * application/x-www-form-urlencoded.
 * <ul>
 *   <li>grant_type MUST be urn:ietf:params:oauth:grant-type:token-exchange; subject_token and
 *       subject_token_type are REQUIRED; actor_token_type is REQUIRED iff actor_token is present.</li>
 *   <li>scope (RFC 6749 section 3.3 syntax) is required by this profile: RFC 8693 leaves an omitted
 *       scope to authorization-server policy, which is not a narrowing, so omission is INDETERMINATE.
 *       Every scope must exist in the administrator-approved scope registry.</li>
 *   <li>At least one audience or resource is required; resource values follow RFC 8707 (absolute
 *       URI, no fragment). An unrestricted audience is not narrower than its parent; MCP 2025-06-18
 *       clients are required to send resource indicators.</li>
 *   <li>authorization_details (RFC 9396) is outside this grammar version and is INDETERMINATE.</li>
 *   <li>The actor (the RFC 8693 "act" claim of the issued token) is resolved from actor_token by a
 *       caller-supplied verifier; an unverifiable actor is INDETERMINATE.</li>
 *   <li>Unknown parameters and repeated single-valued parameters are INDETERMINATE.</li>
 * </ul>
 * A token exchange is a delegation hop, so the child depth must be strictly below the parent's.
 * The request cannot express rows, payment, recipients, objects, depth, validity or purpose (nor
 * the agent when actor_token is absent): these come from the envelope or are unbounded.
 */
public final class OAuthTokenExchangeAdapter implements AuthorityAdapter {
    public static final String TOKEN_EXCHANGE = "urn:ietf:params:oauth:grant-type:token-exchange";
    private static final Set<String> SINGLE = Set.of("grant_type", "scope", "subject_token", "subject_token_type",
            "actor_token", "actor_token_type", "requested_token_type");
    private static final Set<String> MULTI = Set.of("audience", "resource");
    private static final Set<String> TOKEN_TYPES = Set.of(
            "urn:ietf:params:oauth:token-type:access_token", "urn:ietf:params:oauth:token-type:jwt",
            "urn:ietf:params:oauth:token-type:refresh_token", "urn:ietf:params:oauth:token-type:id_token");

    private final Map<String, Set<DataPermission>> scopeRegistry;
    private final Function<String, Optional<String>> verifiedActorResolver;

    /**
     * @param scopeRegistry         administrator-approved scope -> data permission mapping
     * @param verifiedActorResolver maps a cryptographically validated actor_token to its subject; empty if not verifiable
     */
    public OAuthTokenExchangeAdapter(Map<String, Set<DataPermission>> scopeRegistry,
                                     Function<String, Optional<String>> verifiedActorResolver) {
        this.scopeRegistry = Map.copyOf(scopeRegistry);
        this.verifiedActorResolver = verifiedActorResolver;
    }

    @Override public String name() { return "oauth-rfc8693-token-exchange"; }
    @Override public String grammarVersion() { return "3.0.0"; }
    @Override public boolean delegationHop() { return true; }

    @Override
    public Authority normalize(String wire, ConstraintEnvelope envelope) throws UnsupportedWireFormatException {
        Map<String, List<String>> params = parseForm(wire);
        for (String key : params.keySet()) {
            if (key.equals("authorization_details")) {
                throw new UnsupportedWireFormatException("RFC 9396 authorization_details is not supported by this grammar version");
            }
            if (!SINGLE.contains(key) && !MULTI.contains(key)) throw new UnsupportedWireFormatException("Unknown parameter: " + key);
            if (SINGLE.contains(key) && params.get(key).size() != 1) throw new UnsupportedWireFormatException("Repeated parameter: " + key);
        }
        if (!TOKEN_EXCHANGE.equals(one(params, "grant_type"))) throw new UnsupportedWireFormatException("grant_type must be token-exchange");
        if (blank(one(params, "subject_token"))) throw new UnsupportedWireFormatException("subject_token is required");
        requireTokenType(one(params, "subject_token_type"), "subject_token_type");
        String actorToken = one(params, "actor_token");
        String actorTokenType = one(params, "actor_token_type");
        if ((actorToken == null) != (actorTokenType == null)) {
            throw new UnsupportedWireFormatException("actor_token and actor_token_type must appear together");
        }
        if (actorTokenType != null) requireTokenType(actorTokenType, "actor_token_type");
        if (params.containsKey("requested_token_type")) requireTokenType(one(params, "requested_token_type"), "requested_token_type");

        String scope = one(params, "scope");
        if (blank(scope)) throw new UnsupportedWireFormatException("Omitted scope defers to AS policy; not a narrowing");
        Set<DataPermission> data = new LinkedHashSet<>();
        for (String s : scope.split(" ", -1)) {
            if (s.isEmpty()) throw new UnsupportedWireFormatException("Malformed scope delimiter");
            if (!s.chars().allMatch(c -> c == 0x21 || (c >= 0x23 && c <= 0x5B) || (c >= 0x5D && c <= 0x7E))) {
                throw new UnsupportedWireFormatException("Scope token violates RFC 6749 section 3.3");
            }
            Set<DataPermission> mapped = scopeRegistry.get(s);
            if (mapped == null) throw new UnsupportedWireFormatException("Unknown OAuth scope: " + s);
            data.addAll(mapped);
        }

        Set<String> audiences = new LinkedHashSet<>();
        for (String a : params.getOrDefault("audience", List.of())) {
            if (blank(a)) throw new UnsupportedWireFormatException("Empty audience");
            audiences.add(a);
        }
        for (String r : params.getOrDefault("resource", List.of())) {
            try {
                URI uri = new URI(r);
                if (!uri.isAbsolute() || uri.getFragment() != null) {
                    throw new UnsupportedWireFormatException("RFC 8707 resource must be an absolute URI without fragment");
                }
            } catch (URISyntaxException e) {
                throw new UnsupportedWireFormatException("Malformed resource URI");
            }
            audiences.add(r);
        }
        if (audiences.isEmpty()) throw new UnsupportedWireFormatException("An audience or resource indicator is required");

        Set<String> agents = null;
        if (actorToken != null) {
            String actor = verifiedActorResolver.apply(actorToken)
                    .orElseThrow(() -> new UnsupportedWireFormatException("actor_token could not be verified"));
            agents = Set.of(actor);
        }

        Authority.Builder child = Authority.constrainedBy(data, envelope).audiences(audiences);
        if (agents != null) child.agents(agents);
        return child.build();
    }

    private static void requireTokenType(String value, String name) throws UnsupportedWireFormatException {
        if (value == null || !TOKEN_TYPES.contains(value)) throw new UnsupportedWireFormatException("Unsupported " + name);
    }

    private static boolean blank(String s) { return s == null || s.isBlank(); }

    private static String one(Map<String, List<String>> params, String key) {
        List<String> v = params.get(key);
        return v == null ? null : v.get(0);
    }

    static Map<String, List<String>> parseForm(String wire) throws UnsupportedWireFormatException {
        if (wire == null || wire.isEmpty()) throw new UnsupportedWireFormatException("Empty token exchange request");
        Map<String, List<String>> out = new LinkedHashMap<>();
        for (String pair : wire.split("&", -1)) {
            int eq = pair.indexOf('=');
            if (eq <= 0) throw new UnsupportedWireFormatException("Malformed form parameter");
            String key = decode(pair.substring(0, eq));
            String value = decode(pair.substring(eq + 1));
            out.computeIfAbsent(key, k -> new ArrayList<>()).add(value);
        }
        return out;
    }

    /** Strict form decoding: malformed escapes, raw non-ASCII, control characters or invalid UTF-8 are rejected. */
    static String decode(String s) throws UnsupportedWireFormatException {
        byte[] buf = new byte[s.length()];
        int len = 0;
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c == '+') buf[len++] = ' ';
            else if (c == '%') {
                if (i + 2 >= s.length()) throw new UnsupportedWireFormatException("Truncated percent-encoding");
                int hi = Character.digit(s.charAt(i + 1), 16);
                int lo = Character.digit(s.charAt(i + 2), 16);
                if (hi < 0 || lo < 0) throw new UnsupportedWireFormatException("Malformed percent-encoding");
                buf[len++] = (byte) ((hi << 4) | lo);
                i += 2;
            } else if (c > 0x7E || c < 0x21) {
                throw new UnsupportedWireFormatException("Unencoded character in form body");
            } else buf[len++] = (byte) c;
        }
        try {
            String decoded = StandardCharsets.UTF_8.newDecoder().decode(ByteBuffer.wrap(buf, 0, len)).toString();
            if (decoded.chars().anyMatch(ch -> ch < 0x20 || ch == 0x7F)) throw new UnsupportedWireFormatException("Control character");
            return decoded;
        } catch (CharacterCodingException e) {
            throw new UnsupportedWireFormatException("Invalid UTF-8");
        }
    }
}

