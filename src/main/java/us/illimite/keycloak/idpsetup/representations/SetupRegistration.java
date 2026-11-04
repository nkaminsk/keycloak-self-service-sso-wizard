package us.illimite.keycloak.idpsetup.representations;

/** Registration values derived only from the authenticated invitation's server-owned identities. */
@com.fasterxml.jackson.annotation.JsonInclude(com.fasterxml.jackson.annotation.JsonInclude.Include.ALWAYS)
public record SetupRegistration(String providerType, String redirectUri, String entityId,
        boolean temporaryTestCallback, String metadataUrl) { }
