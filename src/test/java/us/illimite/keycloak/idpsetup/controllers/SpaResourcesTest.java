package us.illimite.keycloak.idpsetup.controllers;

import static org.junit.Assert.assertEquals;
import org.junit.Test;

public class SpaResourcesTest {
    @Test public void assetContentTypesDoNotDependOnDefaultLocale() {
        var previous = java.util.Locale.getDefault();
        var display = java.util.Locale.getDefault(java.util.Locale.Category.DISPLAY);
        var format = java.util.Locale.getDefault(java.util.Locale.Category.FORMAT);
        try {
            java.util.Locale.setDefault(java.util.Locale.forLanguageTag("tr-TR"));
            assertEquals("image/gif", SpaResources.contentType("preview.GIF"));
            assertEquals("image/x-icon", SpaResources.contentType("favicon.ICO"));
        } finally {
            java.util.Locale.setDefault(previous);
            java.util.Locale.setDefault(java.util.Locale.Category.DISPLAY, display);
            java.util.Locale.setDefault(java.util.Locale.Category.FORMAT, format);
        }
    }
}
