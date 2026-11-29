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
package us.illimite.keycloak.idpsetup.models.pagination;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertThrows;

import org.junit.Test;

public class PageRequestTest {

    @Test
    public void defaultsAndCapsPageSize() {
        assertEquals(new PageRequest(0, 50), PageRequest.of(null, null));
        assertEquals(new PageRequest(10, 200), PageRequest.of(10, 500));
    }

    @Test
    public void negativePaginationIsRejected() {
        assertThrows(IllegalArgumentException.class, () -> PageRequest.of(-1, 50));
        assertThrows(IllegalArgumentException.class, () -> PageRequest.of(0, -1));
    }
}
