package us.illimite.keycloak.idpsetup.probe;

import java.util.*;
import org.keycloak.broker.oidc.OIDCIdentityProvider;
import org.keycloak.broker.provider.BrokeredIdentityContext;
import org.keycloak.broker.saml.SAMLEndpoint;
import org.keycloak.common.util.Time;
import org.keycloak.dom.saml.v2.assertion.AssertionType;
import org.keycloak.representations.AccessTokenResponse;
import org.keycloak.representations.JsonWebToken;
import org.keycloak.util.JsonSerialization;
import com.fasterxml.jackson.databind.JsonNode;
import us.illimite.keycloak.idpsetup.representations.IdentityProviderSetupProbeResult;

/** Bounded recipient-only preview; never used as a test proof or an audit payload. */
public record ProbeDetails(int run, int recordedAt, String identitySource, String userId,
        List<Source> sources, boolean truncated, String verdict, String messageCode) {
    public ProbeDetails { sources = List.copyOf(sources); }
    public record Claim(String name, String friendlyName, String valueJson) {}
    public record Source(String label, List<Claim> claims) { public Source { claims = List.copyOf(claims); } }
    static final int MAX_BYTES = 65536;

    public static ProbeDetails capture(BrokeredIdentityContext broker, ProbePayload payload, int run) {
        if (run != 1 && run != 2) throw new IllegalArgumentException("Invalid probe run");
        Set<String> secrets = new HashSet<>();
        addSecret(secrets, broker.getIdpConfig().getConfig().get("clientSecret"));
        Object response = broker.getContextData().get(OIDCIdentityProvider.FEDERATED_ACCESS_TOKEN_RESPONSE);
        if (response instanceof AccessTokenResponse tokens) {
            addSecret(secrets, tokens.getToken()); addSecret(secrets, tokens.getRefreshToken()); addSecret(secrets, tokens.getIdToken());
        }
        Object rawIdToken = broker.getContextData().get(OIDCIdentityProvider.FEDERATED_ID_TOKEN);
        if (rawIdToken instanceof String token) addSecret(secrets, token);
        Preview preview = new Preview(secrets);
        String userId = payload.subject() == null ? null : preview.text(payload.subject(), 2048);
        String protocol = broker.getIdpConfig().getProviderId();
        List<Source> sources = new ArrayList<>();
        String identitySource = "OIDC subject (sub)";
        if ("oidc".equals(protocol)) {
            addTokenSource(sources, preview, "ID token claims", broker.getContextData().get(OIDCIdentityProvider.VALIDATED_ID_TOKEN));
            addTokenSource(sources, preview, "Access token claims", broker.getContextData().get(OIDCIdentityProvider.VALIDATED_ACCESS_TOKEN));
            Object userInfo = broker.getContextData().get(OIDCIdentityProvider.USER_INFO);
            if (userInfo instanceof JsonNode node && node.isObject()) userInfo = JsonSerialization.mapper.convertValue(node, Map.class);
            if (userInfo instanceof Map<?, ?> claims) sources.add(new Source("UserInfo claims", preview.claims(claims)));
        } else if ("saml".equals(protocol)) {
            String principalType = broker.getIdpConfig().getConfig().getOrDefault("principalType", "SUBJECT");
            identitySource = "SUBJECT".equals(principalType) ? "SAML NameID"
                    : "SAML attribute: " + preview.text(broker.getIdpConfig().getConfig().getOrDefault("principalAttribute", ""), 256);
            Object material = broker.getContextData().get(SAMLEndpoint.SAML_ASSERTION);
            if (material instanceof AssertionType assertion) {
                List<Claim> identity = new ArrayList<>();
                if (assertion.getIssuer() != null) identity.add(preview.claim("Issuer", null, assertion.getIssuer().getValue()));
                if (payload.actualNameIdFormat() != null) identity.add(preview.claim("NameID format", null, payload.actualNameIdFormat()));
                if (assertion.getSubject() != null && assertion.getSubject().getSubType() != null
                        && assertion.getSubject().getSubType().getBaseID() instanceof org.keycloak.dom.saml.v2.assertion.NameIDType nameId)
                    identity.add(preview.claim("NameID", null, nameId.getValue()));
                sources.add(new Source("SAML identity", identity));
                List<Claim> attributes = new ArrayList<>();
                outer: for (var statement : assertion.getAttributeStatements()) for (var choice : statement.getAttributes()) {
                    var attribute = choice.getAttribute();
                    if (attribute == null) continue;
                    if (preview.fields++ >= 128) { preview.truncated = true; break outer; }
                    Object value = secretName(attribute.getName()) || secretName(attribute.getFriendlyName())
                            ? "[redacted]" : preview.value(attribute.getAttributeValue(), 0);
                    attributes.add(new Claim(preview.text(attribute.getName(), 256),
                            attribute.getFriendlyName() == null ? null : preview.text(attribute.getFriendlyName(), 256), encode(value)));
                }
                sources.add(new Source("SAML attributes", attributes));
            }
        }
        return bounded(new ProbeDetails(run, Time.currentTime(), identitySource, userId, sources, preview.truncated, null, null));
    }

    private static ProbeDetails bounded(ProbeDetails details) {
        List<Source> sources = new ArrayList<>(details.sources());
        try {
            while (JsonSerialization.writeValueAsBytes(details).length > MAX_BYTES - 1024) {
                boolean removed = false;
                for (int i = sources.size() - 1; i >= 0; i--) {
                    Source source = sources.get(i);
                    if (source.claims().isEmpty()) continue;
                    sources.set(i, new Source(source.label(), source.claims().subList(0, source.claims().size() - 1)));
                    removed = true; break;
                }
                if (!removed) break;
                details = new ProbeDetails(details.run(), details.recordedAt(), details.identitySource(), details.userId(), sources, true, null, null);
            }
            return details;
        } catch (java.io.IOException invalid) { throw new IllegalArgumentException("Invalid test preview", invalid); }
    }

    ProbeDetails withResult(IdentityProviderSetupProbeResult result) {
        return new ProbeDetails(run, result.getRecordedAt(), identitySource, userId, sources, truncated,
                result.getVerdict().name(), result.getMessageCode());
    }

    private static void addTokenSource(List<Source> sources, Preview preview, String label, Object token) {
        if (token instanceof JsonWebToken verified)
            sources.add(new Source(label, preview.claims(JsonSerialization.mapper.convertValue(verified, Map.class))));
    }
    private static void addSecret(Set<String> secrets, String value) { if (value != null && !value.isEmpty()) secrets.add(value); }
    private static String encode(Object value) {
        try { return JsonSerialization.writeValueAsString(value); }
        catch (java.io.IOException invalid) { return "\"[unavailable]\""; }
    }
    private static boolean secretName(String name) {
        if (name == null) return false;
        String key = name.toLowerCase(Locale.ROOT).replaceAll("[^a-z0-9]", "");
        return key.contains("secret") || key.contains("password") || key.contains("privatekey") || key.contains("credential")
                || key.endsWith("token") || key.endsWith("apikey") || Set.of("tokens", "passwd", "passphrase", "signingkey", "authorization",
                        "authorizationcode", "clientassertion", "samlresponse", "samlrequest").contains(key);
    }

    private static final class Preview {
        private final Set<String> secrets;
        private int remaining = 8192, nodes, fields;
        private boolean truncated;
        private Preview(Set<String> secrets) { this.secrets = secrets; }
        private boolean knownSecret(String value) { return secrets.stream().anyMatch(value::contains); }
        private String text(String text, int limit) {
            if (knownSecret(text)
                    || text.contains("PRIVATE KEY-----")
                    || text.matches("[A-Za-z0-9_-]{8,}\\.[A-Za-z0-9_-]{8,}\\.[A-Za-z0-9_-]{8,}")) return "[redacted]";
            int length = Math.min(text.length(), Math.min(limit, Math.max(remaining, 0)));
            if (length > 0 && length < text.length() && Character.isHighSurrogate(text.charAt(length - 1))) length--;
            if (length < text.length()) truncated = true;
            remaining -= length;
            return text.substring(0, length) + (length < text.length() ? "…" : "");
        }
        private Claim claim(String name, String friendlyName, Object value) {
            return new Claim(text(name, 256), friendlyName, encode(secretName(name) ? "[redacted]" : value(value, 0)));
        }
        private List<Claim> claims(Map<?, ?> map) {
            List<Claim> claims = new ArrayList<>();
            for (var entry : map.entrySet()) {
                if (fields++ >= 128 || remaining <= 0) { truncated = true; break; }
                if (entry.getKey() instanceof String key) claims.add(claim(key, null, entry.getValue()));
            }
            return List.copyOf(claims);
        }
        private Object value(Object value, int depth) {
            if (++nodes > 256 || depth > 5 || remaining <= 0) { truncated = true; return "[truncated]"; }
            if ((value == null || value instanceof Boolean || value instanceof Number) && knownSecret(String.valueOf(value))) return "[redacted]";
            if (value == null || value instanceof Boolean) return value;
            if (value instanceof Number number) {
                if (number instanceof Double && !Double.isFinite(number.doubleValue()) || number instanceof Float && !Float.isFinite(number.floatValue())) return "[unsupported number]";
                int length = number.toString().length();
                if (length > 2048 || length > remaining) { truncated = true; return "[number exceeds preview limits]"; }
                remaining -= length; return number;
            }
            if (value instanceof String text) return text(text, 2048);
            if (value instanceof org.w3c.dom.Node node) {
                if (secretName(node.getNodeName())) return "[redacted]";
                for (var child = node.getFirstChild(); child != null; child = child.getNextSibling()) {
                    if (child.getNodeType() == org.w3c.dom.Node.ELEMENT_NODE) {
                        truncated = true; return "[structured XML value omitted]";
                    }
                }
                return text(node.getTextContent(), 2048);
            }
            if (value instanceof Map<?, ?> map) {
                Map<String, Object> result = new LinkedHashMap<>();
                for (var entry : map.entrySet()) {
                    if (nodes > 256 || remaining <= 0) { truncated = true; break; }
                    if (entry.getKey() instanceof String key) result.put(text(key, 256), secretName(key) ? "[redacted]" : value(entry.getValue(), depth + 1));
                }
                return result;
            }
            if (value instanceof Collection<?> list) {
                List<Object> result = new ArrayList<>();
                for (Object item : list) {
                    if (result.size() >= 32 || nodes > 256 || remaining <= 0) { truncated = true; break; }
                    result.add(value(item, depth + 1));
                }
                return result;
            }
            return "[unsupported value]";
        }
    }
}
