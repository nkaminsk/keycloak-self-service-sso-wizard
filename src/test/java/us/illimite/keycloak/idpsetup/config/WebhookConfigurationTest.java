package us.illimite.keycloak.idpsetup.config;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertThrows;

import java.util.Base64;

import org.junit.Test;

public class WebhookConfigurationTest {
    @Test
    public void missingKeyAndInvalidSettingsRetainDistinctErrors() {
        assertEquals("Webhook encryption key required", assertThrows(IllegalStateException.class,
                () -> WebhookConfiguration.decodeEncryptionKey(null)).getMessage());
        for (String invalid : new String[]{"", "!", Base64.getEncoder().encodeToString(new byte[31])}) {
            assertEquals("Invalid webhook encryption key", assertThrows(IllegalStateException.class,
                    () -> WebhookConfiguration.decodeEncryptionKey(invalid)).getMessage());
        }
    }

    @Test
    public void decodesTheOperatorSuppliedKeyBytes() {
        byte[] key = new byte[32];
        key[0] = (byte) 0xff;
        assertArrayEquals(key, WebhookConfiguration.decodeEncryptionKey(Base64.getEncoder().encodeToString(key)));
    }
}
