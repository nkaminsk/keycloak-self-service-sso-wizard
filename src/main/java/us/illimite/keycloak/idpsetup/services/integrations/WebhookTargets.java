package us.illimite.keycloak.idpsetup.services.integrations;

import java.net.URI;
import java.util.Locale;
import java.util.Set;
import java.util.LinkedHashSet;

import us.illimite.keycloak.idpsetup.security.network.OutboundNetworkPolicy;

/** Exact operator-approved origins. Management callers must also enforce owner authorization. */
public final class WebhookTargets {
    private WebhookTargets() {}

    /** Parse operator configuration, never a value supplied by the webhook management request. */
    public static Set<String> parseApprovedOrigins(String configured, boolean developmentMode) {
        if (configured == null || configured.isBlank()) return Set.of();
        String[] values = configured.split(",", -1);
        if (values.length > 32) throw new IllegalArgumentException("Too many webhook origins");
        Set<String> origins = new LinkedHashSet<>();
        for (String item : values) {
            String value = item.trim();
            if (value.length() > 512 || value.isBlank()) throw new IllegalArgumentException("Invalid webhook origin");
            URI uri;
            try { uri = URI.create(value); }
            catch (IllegalArgumentException error) { throw new IllegalArgumentException("Invalid webhook origin"); }
            if (uri.getHost() == null || uri.getPort() == 0 || uri.getUserInfo() != null
                    || uri.getFragment() != null || uri.getRawQuery() != null
                    || (uri.getRawPath() != null && !uri.getRawPath().isEmpty())
                    || !("https".equals(uri.getScheme()) || (developmentMode && "http".equals(uri.getScheme())))
                    || !origin(uri).equals(value)) throw new IllegalArgumentException("Invalid webhook origin");
            origins.add(value);
        }
        return Set.copyOf(origins);
    }

    public static URI requireApproved(URI target, Set<String> approvedOrigins, boolean developmentMode) {
        if (target == null || approvedOrigins == null || target.toString().length() > 2048
                || target.getHost() == null || target.getUserInfo() != null || target.getFragment() != null
                || target.getRawQuery() != null || target.getRawPath() == null || target.getRawPath().isBlank()) {
            throw new IllegalArgumentException("Invalid webhook target");
        }
        String scheme = target.getScheme() == null ? "" : target.getScheme().toLowerCase(Locale.ROOT);
        if (!"https".equals(scheme) && !(developmentMode && "http".equals(scheme))) {
            throw new IllegalArgumentException("Webhook HTTPS required");
        }
        URI destination = OutboundNetworkPolicy.normalizeEndpoint(target.toASCIIString(), developmentMode);
        if (!approvedOrigins.contains(origin(destination))) throw new IllegalArgumentException("Webhook origin not approved");
        return destination;
    }

    public static String origin(URI target) {
        if (target == null || target.getHost() == null || target.getScheme() == null) throw new IllegalArgumentException("Invalid webhook origin");
        String scheme = target.getScheme().toLowerCase(Locale.ROOT);
        String host = target.getHost().toLowerCase(Locale.ROOT);
        return scheme + "://" + host + (target.getPort() < 0 ? "" : ":" + target.getPort());
    }
}
