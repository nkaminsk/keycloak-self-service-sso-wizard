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

/** Bounded pagination accepted by admin list and discovery endpoints. */
public record PageRequest(int first, int max) {

    public static final int DEFAULT_MAX = 50;
    public static final int MAX_ALLOWED = 200;

    public static PageRequest of(Integer first, Integer max) {
        int resolvedFirst = first == null ? 0 : first;
        int resolvedMax = max == null ? DEFAULT_MAX : max;
        if (resolvedFirst < 0 || resolvedMax < 0) {
            throw new IllegalArgumentException("Pagination values cannot be negative");
        }
        return new PageRequest(resolvedFirst, Math.min(resolvedMax, MAX_ALLOWED));
    }
}
