package us.illimite.keycloak.idpsetup.security;

import java.net.URI;
import java.util.*;

import us.illimite.keycloak.idpsetup.models.profiles.CompletionUrl;
import us.illimite.keycloak.idpsetup.models.profiles.SetupPolicy;

/** Navigation allowlist, deliberately separate from any outbound HTTP policy. */
public final class CompletionUrlPolicy {
    private final Set<String> origins;
    private final boolean development;

    public CompletionUrlPolicy(Set<String> approvedOrigins, boolean development) {
        this.development = development;
        Set<String> normalized = new HashSet<>();
        for (String candidate : Objects.requireNonNull(approvedOrigins)) {
            URI uri = CompletionUrl.validateStructure(candidate, development);
            if (!(uri.getRawPath().isEmpty() || uri.getRawPath().equals("/")) || uri.getRawQuery() != null) throw SetupPolicy.invalid();
            normalized.add(origin(uri));
        }
        this.origins = Set.copyOf(normalized);
    }

    public String validate(String value) {
        URI uri = CompletionUrl.validateStructure(value, development);
        if (!origins.contains(origin(uri))) throw SetupPolicy.invalid();
        return origin(uri) + (uri.getRawPath().isEmpty() ? "/" : uri.getRawPath());
    }

    public boolean permits(String value) {
        try { validate(value); return true; } catch (IllegalArgumentException e) { return false; }
    }

    public static String origin(URI uri) {
        String scheme = uri.getScheme().toLowerCase(Locale.ROOT);
        int port = uri.getPort();
        return scheme + "://" + uri.getHost().toLowerCase(Locale.ROOT)
                + (port == -1 || (scheme.equals("https") && port == 443) || (scheme.equals("http") && port == 80) ? "" : ":" + port);
    }
}
