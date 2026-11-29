/*
 * Copyright 2025 illimité
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package us.illimite.keycloak.idpsetup.config;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertThrows;
import static org.junit.Assert.assertTrue;

import java.nio.charset.StandardCharsets;

import org.junit.Test;

public class DeploymentPolicyTest {

    @Test
    public void productionRequiresAtLeastThirtyTwoBytesOfRateLimitKeyMaterial() {
        assertThrows(IllegalStateException.class,
                () -> DeploymentPolicy.requireRateLimitHmacKey(null, false));
        assertThrows(IllegalStateException.class,
                () -> DeploymentPolicy.requireRateLimitHmacKey("too-short", false));
        byte[] configured = DeploymentPolicy.requireRateLimitHmacKey(
                "01234567890123456789012345678901", false);
        assertArrayEquals("01234567890123456789012345678901".getBytes(StandardCharsets.UTF_8), configured);
    }

    @Test
    public void productionRejectsLongButRepetitivePlaceholderKeys() {
        for (String placeholder : new String[] {"a".repeat(40), "ab".repeat(20), "changeme".repeat(5)}) {
            assertThrows(placeholder, IllegalStateException.class,
                    () -> DeploymentPolicy.requireRateLimitHmacKey(placeholder, false));
        }
        DeploymentPolicy.requireRateLimitHmacKey("q3Vw8Zr1Lk0pXy7TnBf4Hs9DjMa2Ge6U", false);
    }

    @Test
    public void productionUsesUtf8ByteLengthWithoutChangingConfiguredMaterial() {
        String multibyte = "\u00e0\u00e1\u00e2\u00e3\u00e4\u00e5\u00e6\u00e7";
        assertThrows(IllegalStateException.class,
                () -> DeploymentPolicy.requireRateLimitHmacKey(multibyte, false));
        assertArrayEquals(multibyte.repeat(2).getBytes(StandardCharsets.UTF_8),
                DeploymentPolicy.requireRateLimitHmacKey(multibyte.repeat(2), false));
    }

    @Test
    public void developmentModeUsesOneProcessEphemeralKey() {
        byte[] first = DeploymentPolicy.requireRateLimitHmacKey(null, true);
        byte[] second = DeploymentPolicy.requireRateLimitHmacKey(null, true);
        assertEquals(32, first.length);
        assertArrayEquals(first, second);
        assertArrayEquals(first, DeploymentPolicy.requireRateLimitHmacKey("a".repeat(32), true));
    }

    @Test
    public void developmentFallbackIsNotReportedAsConfiguredSharedKey() {
        assertFalse(DeploymentPolicy.isValidRateLimitHmacKey(null));
        assertFalse(DeploymentPolicy.isValidRateLimitHmacKey(""));
        assertFalse(DeploymentPolicy.isValidRateLimitHmacKey(" ".repeat(32)));
        assertFalse(DeploymentPolicy.isValidRateLimitHmacKey("too-short"));
    }

    @Test
    public void configuredSharedKeyRejectsRepetitivePlaceholder() {
        assertFalse(DeploymentPolicy.isValidRateLimitHmacKey("a".repeat(32)));
        assertTrue(DeploymentPolicy.isValidRateLimitHmacKey("q3Vw8Zr1Lk0pXy7TnBf4Hs9DjMa2Ge6U"));
    }

    @Test
    public void configuredSharedKeyUsesUtf8ByteLength() {
        String multibyte = "\u00e0\u00e1\u00e2\u00e3\u00e4\u00e5\u00e6\u00e7";
        assertFalse(DeploymentPolicy.isValidRateLimitHmacKey(multibyte));
        assertTrue(DeploymentPolicy.isValidRateLimitHmacKey(multibyte.repeat(2)));
    }
}
