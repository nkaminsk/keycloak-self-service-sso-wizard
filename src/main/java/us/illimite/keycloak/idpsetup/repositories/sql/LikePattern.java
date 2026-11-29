package us.illimite.keycloak.idpsetup.repositories.sql;

import java.util.Locale;

public final class LikePattern {
    private LikePattern() {}

    /** Literal, case-insensitive substring pattern for SQL LIKE with '!' as the escape character. */
    public static String containsPattern(String search) {
        return "%" + search.strip().toLowerCase(Locale.ROOT).replace("!", "!!").replace("%", "!%").replace("_", "!_") + "%";
    }
}
