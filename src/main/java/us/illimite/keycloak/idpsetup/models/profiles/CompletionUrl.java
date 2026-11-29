package us.illimite.keycloak.idpsetup.models.profiles;

import java.net.URI;
import java.util.Locale;
import java.util.Set;

public final class CompletionUrl {
    private CompletionUrl() {}

    public static URI validateStructure(String value, boolean development) {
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
}
