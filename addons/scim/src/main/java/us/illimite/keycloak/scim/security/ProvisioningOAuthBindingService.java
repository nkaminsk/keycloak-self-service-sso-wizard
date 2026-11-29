package us.illimite.keycloak.scim.security;

import java.util.Objects;

import us.illimite.keycloak.scim.errors.ProvisioningException;
import us.illimite.keycloak.scim.models.ProvisioningScope;
import us.illimite.keycloak.scim.repositories.provisioning.ProvisioningNativeAccess;
import us.illimite.keycloak.scim.repositories.provisioning.ProvisioningStore;
import us.illimite.keycloak.scim.services.ProvisioningService;

/** Resolves an already authenticated native service-account client to one active scope. */
public final class ProvisioningOAuthBindingService {
    private final ProvisioningStore store;
    private final ProvisioningService lifecycle;

    public ProvisioningOAuthBindingService(ProvisioningStore store,ProvisioningNativeAccess nativeAccess) {
        this.store=Objects.requireNonNull(store);
        this.lifecycle=new ProvisioningService(store,Objects.requireNonNull(nativeAccess));
    }

    /** The caller must first verify the bearer, exact audience, confidential client and service-account subject. */
    public ProvisioningScope resolveActive(String realmId,String verifiedClientInternalId) {
        if(realmId==null||realmId.isBlank()||verifiedClientInternalId==null||verifiedClientInternalId.isBlank())
            throw new ProvisioningException("unauthorized");
        var row=store.clientConnection(realmId,verifiedClientInternalId);
        if(row==null||!realmId.equals(row.realmId)||!verifiedClientInternalId.equals(row.clientId)
            ||!bindingHash(realmId,verifiedClientInternalId).equals(row.clientBindingHash)
            ||!"ACTIVE".equals(row.state))throw new ProvisioningException("unauthorized");
        var scope=row.scope();
        try {lifecycle.connection(scope,true);} catch(ProvisioningException denied) {
            throw new ProvisioningException("unauthorized");
        }
        return scope;
    }

    public static String bindingHash(String realmId,String clientInternalId) {
        if(realmId==null||realmId.isBlank()||clientInternalId==null||clientInternalId.isBlank())
            throw new ProvisioningException("invalid_client_binding");
        return ProvisioningService.hash("client:"+realmId+":"+clientInternalId);
    }
}
