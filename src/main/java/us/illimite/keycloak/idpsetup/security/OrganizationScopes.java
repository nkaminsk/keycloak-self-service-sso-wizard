package us.illimite.keycloak.idpsetup.security;

import java.util.List;
import java.util.Set;
import java.util.TreeSet;

/** Canonical, bounded organization selection shared by issuance, preview and association requests. */
public final class OrganizationScopes {
    public static final int MAX_ORGANIZATIONS = 50;
    private OrganizationScopes() {}
    public static Set<String> requested(String legacy, List<String> ids) {
        if (legacy != null && ids != null) throw new IllegalArgumentException("Supply organizationId or organizationIds, not both");
        if (ids == null) return legacy == null || legacy.isBlank() ? Set.of() : validate(List.of(legacy));
        return validate(ids);
    }
    public static Set<String> validate(List<String> ids) {
        if (ids == null || ids.isEmpty() || ids.size() > MAX_ORGANIZATIONS)
            throw new IllegalArgumentException("Select between 1 and 50 organizations");
        Set<String> result = new TreeSet<>();
        for (String id : ids) {
            if (id == null || id.isBlank() || id.length() > 255 || !id.equals(id.strip())
                    || id.chars().anyMatch(Character::isISOControl) || !result.add(id))
                throw new IllegalArgumentException("Organization IDs must be unique native IDs");
        }
        return Set.copyOf(result);
    }
}
