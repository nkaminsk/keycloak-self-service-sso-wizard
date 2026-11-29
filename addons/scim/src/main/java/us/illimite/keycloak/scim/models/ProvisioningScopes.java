/* Copyright 2026 illimité. Licensed under the Apache License, Version 2.0. */
package us.illimite.keycloak.scim.models;

import java.util.Collection;
import java.util.Locale;
import java.util.Set;
import java.util.TreeSet;
import java.util.stream.Collectors;
import java.util.stream.Stream;

import us.illimite.keycloak.scim.errors.ProvisioningException;

/**
 * What a provisioning token may do, in Auth0's vocabulary: an HTTP verb ({@code get}, {@code post}, {@code put},
 * {@code patch}, {@code delete}) for {@code users} or {@code groups}. Stored canonically on the connection.
 */
public final class ProvisioningScopes {
    private static final java.util.List<String> VERBS = java.util.List.of("get", "post", "put", "patch", "delete");

    public static final Set<String> ALL = Set.copyOf(Stream.of("users", "groups")
            .flatMap(kind -> VERBS.stream().map(verb -> verb + ":" + kind)).toList());
    /** Every user operation and no group operation: the conservative default an issuer widens explicitly. */
    public static final Set<String> DEFAULT = Set.copyOf(VERBS.stream().map(verb -> verb + ":users").toList());

    private ProvisioningScopes() {}

    /** A known, non-empty set with at least one user scope (without one, a directory cannot provision anyone). */
    public static Set<String> validate(Collection<String> requested) {
        if (requested == null || requested.isEmpty() || requested.size() > ALL.size()
                || requested.stream().anyMatch(scope -> scope == null || !ALL.contains(scope)))
            throw new ProvisioningException("invalid_scopes");
        Set<String> scopes = Set.copyOf(requested);
        if (!allowsKind(scopes, "USER")) throw new ProvisioningException("users_scope_required");
        return scopes;
    }

    public static String format(Set<String> scopes) {
        return String.join(" ", new TreeSet<>(scopes));
    }

    public static Set<String> parse(String stored) {
        if (stored == null || stored.isBlank()) return Set.of();
        return Stream.of(stored.trim().split(" +")).filter(ALL::contains).collect(Collectors.toUnmodifiableSet());
    }

    /** @param method an HTTP method; {@code kind} is {@code USER} or {@code GROUP} */
    public static boolean allows(Set<String> scopes, String method, String kind) {
        return scopes.contains(method.toLowerCase(Locale.ROOT) + ":" + plural(kind));
    }

    public static boolean allowsKind(Set<String> scopes, String kind) {
        String suffix = ":" + plural(kind);
        return scopes.stream().anyMatch(scope -> scope.endsWith(suffix));
    }

    private static String plural(String kind) {
        return "GROUP".equals(kind) ? "groups" : "users";
    }

    /** The scope verb a SCIM request needs: its HTTP method, except that POST {@code .search} is a read. */
    public static String operation(String method,String path){
        if(method==null)return null;
        String verb=method.toUpperCase(java.util.Locale.ROOT);
        return "POST".equals(verb)&&path!=null&&path.endsWith("/.search")?"GET":verb;
    }
}
