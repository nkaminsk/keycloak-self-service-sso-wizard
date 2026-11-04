package us.illimite.keycloak.idpsetup.profile;

import java.net.URI;
import java.util.*;

/** Navigation allowlist, deliberately separate from any outbound HTTP policy. */
public final class CompletionUrlPolicy {
    private final Set<String> origins;
    private final boolean development;

    public CompletionUrlPolicy(Set<String> approvedOrigins, boolean development) {
        this.development = development;
        Set<String> normalized = new HashSet<>();
        for (String candidate : Objects.requireNonNull(approvedOrigins)) {
            URI uri = validateStructure(candidate, development);
            if (!(uri.getRawPath().isEmpty() || uri.getRawPath().equals("/")) || uri.getRawQuery() != null) throw SetupPolicy.invalid();
            normalized.add(origin(uri));
        }
        this.origins = Set.copyOf(normalized);
    }

    public String validate(String value) {
        URI uri = validateStructure(value, development);
        if (!origins.contains(origin(uri))) throw SetupPolicy.invalid();
        return origin(uri) + (uri.getRawPath().isEmpty() ? "/" : uri.getRawPath());
    }

    public boolean permits(String value) {
        try { validate(value); return true; } catch (IllegalArgumentException e) { return false; }
    }

    static URI validateStructure(String value, boolean development) {
        if (value == null || value.length() > 2048 || value.codePoints().anyMatch(c -> c <= 32 || c == 127 || c == '\\')
                || value.contains("{") || value.contains("}") || value.matches("(?i).*(%0[0-9a-f]|%1[0-9a-f]|%7f|%5c).*")) throw SetupPolicy.invalid();
        try {
            URI uri = new URI(value);
            String host = uri.getHost();
            boolean local = host != null && Set.of("localhost", "127.0.0.1", "[::1]").contains(host.toLowerCase(Locale.ROOT));
            if (host == null || host.endsWith(".") || uri.getRawUserInfo() != null || uri.getRawFragment() != null
                    || uri.getRawQuery() != null || uri.getPort() == 0 || uri.getPort() > 65535
                    || !("https".equalsIgnoreCase(uri.getScheme()) || (development && local && "http".equalsIgnoreCase(uri.getScheme())))
                    || !uri.normalize().equals(uri)) throw SetupPolicy.invalid();
            return uri;
        } catch (java.net.URISyntaxException e) { throw SetupPolicy.invalid(); }
    }

    static String origin(URI uri) {
        String scheme = uri.getScheme().toLowerCase(Locale.ROOT);
        int port = uri.getPort();
        return scheme + "://" + uri.getHost().toLowerCase(Locale.ROOT)
                + (port == -1 || (scheme.equals("https") && port == 443) || (scheme.equals("http") && port == 80) ? "" : ":" + port);
    }
}
