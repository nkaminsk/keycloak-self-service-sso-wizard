package us.illimite.keycloak.idpsetup.models.profiles;

import java.util.regex.Pattern;

/** Converts recipient-facing OIDC sources to the dotted paths used by Keycloak's claim mapper. */
public final class MappingSourceNames {
    private static final Pattern URI_SCHEME = Pattern.compile("^[A-Za-z][A-Za-z0-9+.-]*:");

    private MappingSourceNames() {}

    public static boolean valid(SetupPolicy.Protocol protocol, String source) {
        if (source == null || source.isBlank() || source.length() > 256 || source.codePoints().anyMatch(
                c -> Character.isISOControl(c) || "<>${}|".indexOf(c) >= 0 || c == 0x2028 || c == 0x2029)) return false;
        boolean path = protocol == SetupPolicy.Protocol.oidc && !URI_SCHEME.matcher(source).find();
        return !(path ? source.replace("\\.", "") : source).contains("\\");
    }

    public static String nativeOidcClaim(String source) {
        return URI_SCHEME.matcher(source).find() ? source.replace(".", "\\.") : source;
    }

    public static String editableOidcClaim(String nativeClaim) {
        if (nativeClaim == null) return null;
        String literal = nativeClaim.replace("\\.", ".");
        return URI_SCHEME.matcher(literal).find() && nativeClaim.equals(nativeOidcClaim(literal)) ? literal : nativeClaim;
    }
}
