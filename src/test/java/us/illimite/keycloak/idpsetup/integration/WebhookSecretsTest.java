package us.illimite.keycloak.idpsetup.integration;

import static org.junit.Assert.*;
import java.nio.charset.StandardCharsets;
import org.junit.Test;

public class WebhookSecretsTest {
    @Test public void ciphertextIsBoundToRealmAndDestination() {
        byte[] master = "0123456789abcdef0123456789abcdef".getBytes(StandardCharsets.UTF_8);
        WebhookSecrets vault = new WebhookSecrets(master);
        byte[] secret = "one-time-secret-value".getBytes(StandardCharsets.UTF_8);
        String stored = vault.encryptRealm("realm", "hook", secret);
        assertFalse(stored.contains("one-time-secret-value"));
        assertArrayEquals(secret, vault.decryptRealm("realm", "hook", stored));
        assertThrows(IllegalArgumentException.class, () -> vault.decryptRealm("other", "hook", stored));
        assertThrows(IllegalArgumentException.class, () -> vault.decryptRealm("realm", "other", stored));
    }
}
