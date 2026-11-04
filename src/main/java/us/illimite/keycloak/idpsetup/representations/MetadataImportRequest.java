package us.illimite.keycloak.idpsetup.representations;

/** Closed-schema URL import; credentials and client-selected provider identities are never accepted. */
public record MetadataImportRequest(String providerType, String url) {
    @com.fasterxml.jackson.annotation.JsonCreator(mode = com.fasterxml.jackson.annotation.JsonCreator.Mode.DELEGATING)
    public static MetadataImportRequest fromJson(com.fasterxml.jackson.databind.JsonNode input) {
        if (input == null || !input.isObject() || input.size() != 2
                || !input.hasNonNull("providerType") || !input.get("providerType").isTextual()
                || !input.hasNonNull("url") || !input.get("url").isTextual())
            throw new IllegalArgumentException("Invalid metadata import request");
        return new MetadataImportRequest(input.get("providerType").textValue(), input.get("url").textValue());
    }
}
