package us.illimite.keycloak.idpsetup.models.api;

/** Bootstrap config injected into the wizard shell as {@code window.__IDP_SETUP_CONFIG__}. */
public final class SetupWizardBootstrap {
    public String serverBaseUrl;
    public String realm;

    public SetupWizardBootstrap() {
    }

    public SetupWizardBootstrap(String serverBaseUrl, String realm) {
        this.serverBaseUrl = serverBaseUrl;
        this.realm = realm;
    }
}
