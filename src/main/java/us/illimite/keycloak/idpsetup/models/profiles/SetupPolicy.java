package us.illimite.keycloak.idpsetup.models.profiles;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.*;
import com.fasterxml.jackson.core.JsonParser;
import com.fasterxml.jackson.core.StreamReadConstraints;
import com.fasterxml.jackson.databind.*;
import com.fasterxml.jackson.databind.json.JsonMapper;

/** Versioned immutable authority. Never deserialize policies with the permissive application mapper. */
public record SetupPolicy(int schemaVersion, Set<Protocol> allowedProtocols,
        Set<String> allowedProviderIds, Set<OidcAuthMethod> allowedOidcAuthMethods,
        int defaultTtlSeconds, int maxTtlSeconds, boolean requireTwoSuccessfulTests,
        boolean allowDraftCorrections, List<MappingRule> mappings, Branding branding,
        Completion completion, Set<MaintenanceCapability> maintenanceCapabilities,
        Domains domains,
        @com.fasterxml.jackson.annotation.JsonInclude(com.fasterxml.jackson.annotation.JsonInclude.Include.NON_EMPTY)
        List<MappingRule> additionalMappings) {

    public SetupPolicy(int schemaVersion, Set<Protocol> allowedProtocols, Set<String> allowedProviderIds,
            Set<OidcAuthMethod> allowedOidcAuthMethods, int defaultTtlSeconds, int maxTtlSeconds,
            boolean requireTwoSuccessfulTests, boolean allowDraftCorrections, List<MappingRule> mappings,
            Branding branding, Completion completion, Set<MaintenanceCapability> maintenanceCapabilities, Domains domains) {
        this(schemaVersion, allowedProtocols, allowedProviderIds, allowedOidcAuthMethods, defaultTtlSeconds, maxTtlSeconds,
                requireTwoSuccessfulTests, allowDraftCorrections, mappings, branding, completion, maintenanceCapabilities, domains, List.of());
    }

    public static final int MAX_JSON_BYTES = 65536;
    private static final ObjectMapper JSON = JsonMapper.builder()
            .enable(DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES,
                    DeserializationFeature.FAIL_ON_MISSING_CREATOR_PROPERTIES,
                    DeserializationFeature.FAIL_ON_NULL_FOR_PRIMITIVES,
                    DeserializationFeature.FAIL_ON_NUMBERS_FOR_ENUMS,
                    DeserializationFeature.FAIL_ON_TRAILING_TOKENS)
            .disable(MapperFeature.ALLOW_COERCION_OF_SCALARS)
            .disable(DeserializationFeature.ACCEPT_FLOAT_AS_INT)
            .enable(MapperFeature.SORT_PROPERTIES_ALPHABETICALLY)
            .enable(SerializationFeature.ORDER_MAP_ENTRIES_BY_KEYS).build();
    static {
        JSON.getFactory().enable(JsonParser.Feature.STRICT_DUPLICATE_DETECTION);
        JSON.getFactory().setStreamReadConstraints(StreamReadConstraints.builder()
                .maxNestingDepth(16).maxStringLength(MAX_JSON_BYTES).maxNumberLength(10).build());
    }

    public SetupPolicy {
        if (schemaVersion != 1 && schemaVersion != 2) throw invalid();
        allowedProtocols = ordered(allowedProtocols);
        allowedProviderIds = ordered(allowedProviderIds);
        allowedOidcAuthMethods = ordered(allowedOidcAuthMethods);
        maintenanceCapabilities = ordered(maintenanceCapabilities);
        if (allowedProtocols.isEmpty() || allowedProviderIds.isEmpty()
                || !Set.of("generic-saml", "generic-oidc").containsAll(allowedProviderIds)
                || !providersMatchProtocols(allowedProtocols, allowedProviderIds)
                || (allowedProtocols.contains(Protocol.oidc) && allowedOidcAuthMethods.isEmpty())
                || defaultTtlSeconds < 1 || maxTtlSeconds < defaultTtlSeconds || maxTtlSeconds > 2592000) throw invalid();
        mappings = List.copyOf(Objects.requireNonNull(mappings));
        additionalMappings = List.copyOf(Objects.requireNonNull(additionalMappings));
        if (additionalMappings.size() > 32 || schemaVersion == 1 && !additionalMappings.isEmpty()
                || additionalMappings.stream().anyMatch(rule -> rule.required() || !rule.sourceEditable())) throw invalid();
        var all = new ArrayList<>(mappings); all.addAll(additionalMappings);
        if (all.stream().map(MappingRule::id).distinct().count() != all.size()
                || all.stream().map(MappingRule::target).distinct().count() != all.size()) throw invalid();
        if (mappings.size() > 32 || mappings.stream().map(MappingRule::id).distinct().count() != mappings.size()
                || mappings.stream().map(MappingRule::target).distinct().count() != mappings.size()) throw invalid();
        for (MappingRule rule : all) {
            if (rule.required() && !rule.defaultSourceByProtocol().keySet().containsAll(allowedProtocols)) throw invalid();
            if ("username".equals(rule.target()) && rule.defaultSourceByProtocol().values().stream()
                    .anyMatch(source -> source.kind() == SourceKind.SAML_ATTRIBUTE_FRIENDLY_NAME)) throw invalid();
        }
        Objects.requireNonNull(branding); Objects.requireNonNull(completion);
        Objects.requireNonNull(domains);
        if (!maintenanceCapabilities.isEmpty() && !requireTwoSuccessfulTests) throw invalid();
    }

    private static boolean allowedProtocolsContains(Set<Protocol> protocols, String provider) {
        return protocols.contains(provider.equals("generic-saml") ? Protocol.saml : Protocol.oidc);
    }

    private static boolean providersMatchProtocols(Set<Protocol> protocols, Set<String> providers) {
        for (String provider : providers) if (!allowedProtocolsContains(protocols, provider)) return false;
        return true;
    }

    public enum Protocol { saml, oidc }
    public enum OidcAuthMethod { client_secret_post, client_secret_basic, client_secret_jwt, private_key_jwt }
    public enum SourceKind { OIDC_CLAIM, SAML_ATTRIBUTE_NAME, SAML_ATTRIBUTE_FRIENDLY_NAME }
    public enum MaintenanceCapability { CREDENTIAL_ROTATION, ENDPOINTS, DISPLAY_NAME, PROFILE_MAPPINGS, CERTIFICATE_ADD, CERTIFICATE_REPLACE, CERTIFICATE_RETIRE }

    public record MappingSource(SourceKind kind, String name) {
        public MappingSource {
            Objects.requireNonNull(kind);
            plain(name, 256);
        }
    }
    public record MappingRule(String id, String label, String target, boolean required,
            boolean sourceEditable, Map<Protocol, MappingSource> defaultSourceByProtocol) {
        public MappingRule {
            if (id == null || !id.matches("[A-Za-z][A-Za-z0-9_-]{0,63}")) throw invalid();
            plain(label, 80);
            MappingTargetPolicy.requireSafeName(target);
            defaultSourceByProtocol = Collections.unmodifiableMap(new TreeMap<>(Objects.requireNonNull(defaultSourceByProtocol)));
            defaultSourceByProtocol.forEach((protocol, source) -> {
                if (source == null || (protocol == Protocol.oidc) != (source.kind() == SourceKind.OIDC_CLAIM)) throw invalid();
            });
        }
    }
    @com.fasterxml.jackson.annotation.JsonInclude(com.fasterxml.jackson.annotation.JsonInclude.Include.ALWAYS)
    public record Branding(String name, String logoAssetId, String accent,
            @com.fasterxml.jackson.annotation.JsonInclude(com.fasterxml.jackson.annotation.JsonInclude.Include.NON_NULL)
            String headerColor,
            @com.fasterxml.jackson.annotation.JsonInclude(com.fasterxml.jackson.annotation.JsonInclude.Include.NON_NULL)
            String welcomeHeading,
            @com.fasterxml.jackson.annotation.JsonInclude(com.fasterxml.jackson.annotation.JsonInclude.Include.NON_NULL)
            String welcomeText,
            @com.fasterxml.jackson.annotation.JsonInclude(com.fasterxml.jackson.annotation.JsonInclude.Include.NON_NULL)
            String introduction) {
        public Branding(String name, String logoAssetId, String accent, String headerColor,
                String welcomeHeading, String welcomeText) {
            this(name, logoAssetId, accent, headerColor, welcomeHeading, welcomeText, null);
        }
        public Branding(String name, String logoAssetId, String accent, String introduction) {
            this(name, logoAssetId, accent, null, null, null, introduction);
        }
        public Branding(String name, String logoAssetId, String accent) {
            this(name, logoAssetId, accent, null, null, null);
        }
        public Branding(String name, String logoAssetId, String accent, String welcomeHeading, String welcomeText) {
            this(name, logoAssetId, accent, null, welcomeHeading, welcomeText);
        }
        public Branding {
            SetupBrandingPolicy.validate(name, logoAssetId, accent);
            SetupBrandingPolicy.introduction(introduction);
            if (headerColor != null) SetupBrandingPolicy.validateColor(headerColor);
            welcomeHeading = welcomeHeading == null || welcomeHeading.isBlank() ? null : welcomeHeading.strip();
            welcomeText = welcomeText == null || welcomeText.isBlank() ? null : welcomeText.replace("\r\n", "\n").strip();
            if (welcomeHeading != null) plain(welcomeHeading, 80);
            if (welcomeText != null) {
                if (welcomeText.length() > 500) throw invalid();
                plain(welcomeText.replace("\n", ""), 500);
            }
        }
    }
    @com.fasterxml.jackson.annotation.JsonInclude(com.fasterxml.jackson.annotation.JsonInclude.Include.ALWAYS)
    public record Completion(String supportUrl, String returnUrl) {
        public Completion {
            if (supportUrl != null) CompletionUrl.validateStructure(supportUrl, false);
            if (returnUrl != null) CompletionUrl.validateStructure(returnUrl, false);
        }
    }
    /** Persisted v1 fields retained for canonical snapshot compatibility; new policies require both false. */
    public record Domains(boolean verificationRequired, boolean routingPublicationAllowed) {
        public Domains { if (routingPublicationAllowed && !verificationRequired) throw invalid(); }
    }
    public static SetupPolicy parse(String json) {
        if (json == null || json.getBytes(StandardCharsets.UTF_8).length > MAX_JSON_BYTES) throw invalid();
        try {
            JsonNode tree = JSON.readTree(json);
            if (!(tree instanceof com.fasterxml.jackson.databind.node.ObjectNode object)) throw invalid();
            // Old snapshots omit the v2 extension; serialization keeps their canonical bytes unchanged.
            if (!object.has("additionalMappings")) object.putArray("additionalMappings");
            if (object.get("branding") instanceof com.fasterxml.jackson.databind.node.ObjectNode branding) {
                if (!branding.has("headerColor")) branding.putNull("headerColor");
                if (!branding.has("welcomeHeading")) branding.putNull("welcomeHeading");
                if (!branding.has("welcomeText")) branding.putNull("welcomeText");
                JsonNode introduction = branding.path("introduction");
                if (introduction.isMissingNode()) branding.putNull("introduction");
                else if (!introduction.isNull() && !introduction.isTextual()) throw invalid();
            }
            return JSON.treeToValue(object, SetupPolicy.class);
        }
        catch (Exception e) { throw new IllegalArgumentException("Invalid setup policy"); }
    }

    public String canonicalJson() {
        try { return JSON.writeValueAsString(this); }
        catch (Exception e) { throw new IllegalStateException("Cannot encode setup policy", e); }
    }

    public String hash() { return sha256(canonicalJson().getBytes(StandardCharsets.UTF_8)); }

    public static String sha256(byte[] value) {
        try { return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(value)); }
        catch (Exception e) { throw new IllegalStateException(e); }
    }

    public void validateTargets(Set<String> nativeAttributes, boolean explicitOwnerProfile) {
        mappings.forEach(rule -> MappingTargetPolicy.validate(rule.target(), nativeAttributes, explicitOwnerProfile));
        additionalMappings.forEach(rule -> MappingTargetPolicy.validate(rule.target(), nativeAttributes, true));
    }

    public List<MappingRule> allMappings() {
        var all = new ArrayList<>(mappings); all.addAll(additionalMappings); return List.copyOf(all);
    }

    public void requireOidcAuthMethod(String nativeMethod) {
        OidcAuthMethod method;
        try { method = OidcAuthMethod.valueOf(nativeMethod); }
        catch (RuntimeException invalid) { throw invalid(); }
        if (method == OidcAuthMethod.private_key_jwt || !allowedOidcAuthMethods.contains(method)) throw invalid();
    }

    /** Issuers can reduce protocol/lifetime scope and require tests, never relax authority. */
    public SetupPolicy narrow(Set<Protocol> protocols, int ttl, boolean requireTwo) {
        if (protocols == null || protocols.isEmpty() || !allowedProtocols.containsAll(protocols)
                || ttl < 1 || ttl > maxTtlSeconds || (requireTwoSuccessfulTests && !requireTwo)) throw invalid();
        Set<String> providers = new TreeSet<>(allowedProviderIds);
        providers.removeIf(id -> !allowedProtocolsContains(protocols, id));
        return new SetupPolicy(schemaVersion, protocols, providers, allowedOidcAuthMethods, ttl, ttl, requireTwo,
                allowDraftCorrections, mappings, branding, completion, maintenanceCapabilities, domains, additionalMappings);
    }

    /** A protocol-specific default can still supply invitation limits and presentation to credential rotation. */
    public SetupPolicy forCredentialRotation(Protocol target) {
        SetupPolicy fallback = generic();
        Set<OidcAuthMethod> methods = allowedOidcAuthMethods.isEmpty()
                ? fallback.allowedOidcAuthMethods() : allowedOidcAuthMethods;
        return new SetupPolicy(fallback.schemaVersion(), Set.of(target), Set.of("generic-" + target.name()), methods,
                defaultTtlSeconds, maxTtlSeconds, requireTwoSuccessfulTests, allowDraftCorrections,
                fallback.mappings(), branding, completion, Set.of(), domains);
    }

    public SetupPolicy withCompletionDefaults(Completion defaults) {
        return new SetupPolicy(schemaVersion, allowedProtocols, allowedProviderIds, allowedOidcAuthMethods,
                defaultTtlSeconds, maxTtlSeconds, requireTwoSuccessfulTests, allowDraftCorrections, mappings,
                branding, new Completion(completion.supportUrl() == null ? defaults.supportUrl() : completion.supportUrl(),
                        completion.returnUrl() == null ? defaults.returnUrl() : completion.returnUrl()), maintenanceCapabilities, domains, additionalMappings);
    }

    public static SetupPolicy generic() {
        return new SetupPolicy(1, Set.of(Protocol.saml, Protocol.oidc), Set.of("generic-saml", "generic-oidc"),
                Set.of(OidcAuthMethod.client_secret_post, OidcAuthMethod.client_secret_basic),
                604800, 2592000, false, true, List.of(
                    defaultRule("email", "Email", "email"),
                    defaultRule("firstName", "First name", "given_name"),
                    defaultRule("lastName", "Last name", "family_name")),
                new Branding("Identity provider setup", null, "#006D77"), new Completion(null, null), Set.of(),
                new Domains(false, false));
    }

    private static MappingRule defaultRule(String id, String label, String oidc) {
        return new MappingRule(id, label, id, false, true, Map.of(
                Protocol.oidc, new MappingSource(SourceKind.OIDC_CLAIM, oidc),
                Protocol.saml, new MappingSource(SourceKind.SAML_ATTRIBUTE_NAME, id)));
    }

    public static void plain(String value, int max) {
        if (value == null || value.isBlank() || value.length() > max || value.codePoints().anyMatch(c -> Character.isISOControl(c) || c == '<' || c == '>' || c == 0x2028 || c == 0x2029)) throw invalid();
    }

    private static <T extends Comparable<? super T>> Set<T> ordered(Set<T> values) {
        return Collections.unmodifiableSet(new TreeSet<>(Objects.requireNonNull(values)));
    }
    public static IllegalArgumentException invalid() { return new IllegalArgumentException("Invalid setup policy"); }
}
