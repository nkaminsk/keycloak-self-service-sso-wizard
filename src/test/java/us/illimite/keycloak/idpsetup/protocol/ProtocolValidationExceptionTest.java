package us.illimite.keycloak.idpsetup.protocol;

import static org.junit.Assert.assertEquals;
import org.junit.Test;

public class ProtocolValidationExceptionTest {
    @Test public void errorCodesDoNotDependOnDefaultLocale() {
        var previous = java.util.Locale.getDefault();
        var display = java.util.Locale.getDefault(java.util.Locale.Category.DISPLAY);
        var format = java.util.Locale.getDefault(java.util.Locale.Category.FORMAT);
        try {
            java.util.Locale.setDefault(java.util.Locale.forLanguageTag("tr-TR"));
            assertEquals("invalid_client_id", ProtocolValidationException.invalid("clientId").getCode());
        } finally {
            java.util.Locale.setDefault(previous);
            java.util.Locale.setDefault(java.util.Locale.Category.DISPLAY, display);
            java.util.Locale.setDefault(java.util.Locale.Category.FORMAT, format);
        }
    }
}
