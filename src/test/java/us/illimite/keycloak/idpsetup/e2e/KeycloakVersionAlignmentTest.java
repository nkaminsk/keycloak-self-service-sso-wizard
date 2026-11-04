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
package us.illimite.keycloak.idpsetup.e2e;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import org.junit.Test;

public class KeycloakVersionAlignmentTest {

    @Test
    public void e2eImageUsesTheMavenKeycloakVersion() {
        String version = System.getProperty("keycloak.version");
        assertNotNull("pom.xml must expose keycloak.version to tests", version);
        assertEquals("quay.io/keycloak/keycloak:" + version, KeycloakContainer.KEYCLOAK_IMAGE);
    }

    @Test
    public void defaultHarnessBuildsItsOwnImage() {
        assertFalse(KeycloakContainer.usesPrebuiltImage(null));
        assertFalse(KeycloakContainer.usesPrebuiltImage("  "));
        assertEquals(KeycloakContainer.IMAGE_TAG, KeycloakContainer.runImage(null));
    }

    @Test
    public void explicitLocalImageBypassesBuild() {
        assertTrue(KeycloakContainer.usesPrebuiltImage("combined.local:26.7.5"));
        assertEquals("combined.local:26.7.5", KeycloakContainer.runImage(" combined.local:26.7.5 "));
        assertTrue(KeycloakContainer.usesPrebuiltImage(KeycloakContainer.IMAGE_TAG));
    }
}
