package us.illimite.keycloak.scim.provisioning.scim;

import us.illimite.keycloak.scim.provisioning.ProvisioningService.Resource;

/** Scalar binding and local account state used while checking a model-backed directory. */
record DirectoryCandidate(Resource resource, Boolean localUserEnabled) {
    static String select(String kind) {
        String columns = "select p.id,p.nativeId,p.externalId,p.active,p.version,";
        if ("GROUP".equals(kind))
            return columns + "cast(null as Boolean) from ProvisionedResourceEntity p";
        return columns + "u.enabled from ProvisionedResourceEntity p left join UserEntity u"
                + " on u.id=p.nativeId and u.realmId=p.realmId and u.federationLink is null";
    }

    static DirectoryCandidate from(Object[] row) {
        var resource = new Resource((String) row[0], (String) row[1], (String) row[2],
                (Boolean) row[3], (Long) row[4]);
        return new DirectoryCandidate(resource, (Boolean) row[5]);
    }
}
