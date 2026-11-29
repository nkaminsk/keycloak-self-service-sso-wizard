package us.illimite.keycloak.idpsetup.services.probes;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Comparator;
import java.util.Map;
import java.util.TreeMap;
import java.util.stream.Stream;
import org.keycloak.models.IdentityProviderMapperModel;
import org.keycloak.models.IdentityProviderModel;

/** Hashes the native provider and mapper configuration, including credential values, without persisting them. */
public final class ProbeConfigurationFingerprint {
    private ProbeConfigurationFingerprint() { }

    public static String compute(IdentityProviderModel provider, Stream<IdentityProviderMapperModel> mappers) {
        if (provider == null || mappers == null) throw new IllegalArgumentException("Provider and mappers required");
        MessageDigest hash;
        try { hash = MessageDigest.getInstance("SHA-256"); }
        catch (NoSuchAlgorithmException e) { throw new IllegalStateException(e); }
        add(hash, "provider", provider.getProviderId());
        add(hash, "id", provider.getInternalId());
        add(hash, "alias", provider.getAlias());
        provider.getOrganizationIds().stream().sorted().forEach(id -> add(hash, "organization", id));
        add(hash, "displayName", provider.getDisplayName());
        add(hash, "enabled", Boolean.toString(provider.isEnabled()));
        add(hash, "hideOnLogin", String.valueOf(provider.isHideOnLogin()));
        add(hash, "linkOnly", String.valueOf(provider.isLinkOnly()));
        add(hash, "storeToken", String.valueOf(provider.isStoreToken()));
        add(hash, "trustEmail", String.valueOf(provider.isTrustEmail()));
        add(hash, "firstFlow", provider.getFirstBrokerLoginFlowId());
        add(hash, "postFlow", provider.getPostBrokerLoginFlowId());
        addMap(hash, provider.getConfig());
        var mapperValues = mappers.map(mapper -> {
            MessageDigest nested;
            try { nested = MessageDigest.getInstance("SHA-256"); }
            catch (NoSuchAlgorithmException e) { throw new IllegalStateException(e); }
            add(nested, "name", mapper.getName());
            add(nested, "provider", mapper.getIdentityProviderMapper());
            addMap(nested, mapper.getConfig());
            return java.util.HexFormat.of().formatHex(nested.digest());
        }).sorted(Comparator.naturalOrder()).toList();
        add(hash, "mapperCount", Integer.toString(mapperValues.size()));
        mapperValues.forEach(value -> add(hash, "mapper", value));
        return java.util.HexFormat.of().formatHex(hash.digest());
    }

    private static void addMap(MessageDigest hash, Map<String, String> values) {
        TreeMap<String, String> sorted = new TreeMap<>(values == null ? Map.of() : values);
        add(hash, "mapSize", Integer.toString(sorted.size()));
        sorted.forEach((key, value) -> add(hash, key, value));
    }

    private static void add(MessageDigest hash, String key, String value) {
        bytes(hash, key);
        bytes(hash, value);
    }

    private static void bytes(MessageDigest hash, String value) {
        if (value == null) { hash.update(ByteBuffer.allocate(4).putInt(-1).array()); return; }
        byte[] utf8 = value.getBytes(StandardCharsets.UTF_8);
        hash.update(ByteBuffer.allocate(4).putInt(utf8.length).array());
        hash.update(utf8);
    }
}
