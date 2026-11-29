package us.illimite.keycloak.idpsetup.models.api;

/** Bootstrap config injected into the admin panel shell as {@code window.__IDP_ADMIN_CONFIG__}. */
public final class SetupAdminBootstrap {
    public String serverBaseUrl;
    /** Realm the panel authenticates against (the realm it is served from). */
    public String loginRealm;
    public String clientId;
    /** Enables the master panel's cross-realm workspace. */
    public boolean multiRealm;

    public SetupAdminBootstrap() {
    }

    public SetupAdminBootstrap(String serverBaseUrl, String loginRealm, String clientId, boolean multiRealm) {
        this.serverBaseUrl = serverBaseUrl;
        this.loginRealm = loginRealm;
        this.clientId = clientId;
        this.multiRealm = multiRealm;
    }
}
