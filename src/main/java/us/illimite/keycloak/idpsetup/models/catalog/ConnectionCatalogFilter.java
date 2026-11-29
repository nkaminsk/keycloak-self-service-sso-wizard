package us.illimite.keycloak.idpsetup.models.catalog;

/** Validated filters for the realm's native connection catalog. */
public record ConnectionCatalogFilter(String realmId, String organizationId, boolean realmOnly, String search) {
    public static boolean supportedProtocol(String providerId) {
        return "oidc".equals(providerId) || "saml".equals(providerId);
    }
}
