package us.illimite.keycloak.idpsetup.repository;

import java.util.Locale;

final class CatalogSearch {
    private CatalogSearch() {}

    /** Literal, case-insensitive substring pattern for SQL LIKE with '!' as the escape character. */
    static String containsPattern(String search) {
        return "%" + search.strip().toLowerCase(Locale.ROOT).replace("!", "!!").replace("%", "!%").replace("_", "!_") + "%";
    }
}
