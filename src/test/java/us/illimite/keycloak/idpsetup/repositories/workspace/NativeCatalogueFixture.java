package us.illimite.keycloak.idpsetup.repositories.workspace;

import java.util.HashSet;
import java.util.List;
import org.keycloak.models.IdentityProviderModel;
import org.keycloak.models.OrganizationModel;
import jakarta.persistence.EntityManager;

/** Uses real Hibernate queries for catalogue discovery alongside the native model test doubles. */
public final class NativeCatalogueFixture implements AutoCloseable {
    private final WorkspaceRepositoryTest.Database db;
    public NativeCatalogueFixture(List<IdentityProviderModel> providers, List<OrganizationModel> organizations) {
        this(providers, organizations, "");
    }
    public NativeCatalogueFixture(List<IdentityProviderModel> providers, List<OrganizationModel> organizations, String databaseOptions) {
        db = new WorkspaceRepositoryTest.Database(databaseOptions);
        db.realm("realm", "realm");
        db.realm("foreign", "foreign");
        var ids = new HashSet<String>();
        for (var org : organizations) {
            ids.add(org.getId());
            db.organization(org.getId(), org.getName(), "realm");
            db.em.find(WorkspaceRepositoryTest.OrganizationRow.class, org.getId()).alias = org.getAlias();
        }
        for (var provider : providers) {
            db.connection(provider.getInternalId(), "realm", provider.getAlias(), provider.getProviderId(),
                    provider.isEnabled(), provider.getConfig());
            db.em.find(org.keycloak.models.jpa.entities.IdentityProviderEntity.class, provider.getInternalId())
                    .setDisplayName(provider.getDisplayName());
            for (String id : provider.getOrganizationIds()) {
                if (ids.add(id)) db.organization(id, id, "foreign");
                db.associate(provider.getInternalId(), id);
            }
        }
        db.flush();
    }
    public EntityManager em() { return db.em; }
    public void close() { db.close(); }
}
