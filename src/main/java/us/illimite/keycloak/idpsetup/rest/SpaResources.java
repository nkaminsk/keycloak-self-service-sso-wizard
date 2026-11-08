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
package us.illimite.keycloak.idpsetup.rest;

import java.io.IOException;
import java.io.InputStream;

import jakarta.ws.rs.core.MediaType;
import jakarta.ws.rs.core.Response;

/**
 * Shared helpers for serving a self-contained single-page app that is bundled into this extension JAR (under a
 * classpath root such as {@code idp-setup-ui} or {@code idp-setup-admin-ui}). Used by both the public setup
 * wizard ({@link SetupAppResource}) and the admin panel ({@link AdminConsoleAppResource}); neither depends on a
 * Keycloak theme or FreeMarker.
 */
final class SpaResources {

    private SpaResources() {
    }

    /**
     * Reads a classpath resource from the extension JAR, trying both the defining and the thread context class
     * loader (provider JARs are loaded in their own module).
     */
    static InputStream classpath(String resource) {
        InputStream in = SpaResources.class.getClassLoader().getResourceAsStream(resource);
        return in != null ? in : Thread.currentThread().getContextClassLoader().getResourceAsStream(resource);
    }

    /**
     * Serves a content-hashed static asset ({@code {resourceRoot}/assets/{path}}) with an aggressive,
     * immutable cache policy. Rejects path traversal and missing files with 404.
     */
    static Response serveAsset(String resourceRoot, String path) throws IOException {
        if (path == null || path.contains("..")) {
            return Response.status(Response.Status.NOT_FOUND).build();
        }
        InputStream in = classpath(resourceRoot + "/assets/" + path);
        if (in == null) {
            return Response.status(Response.Status.NOT_FOUND).build();
        }
        try (InputStream stream = in) {
            byte[] bytes = stream.readAllBytes();
            return Response.ok(bytes)
                    .type(contentType(path))
                    // Vite emits content-hashed asset filenames, so they are safe to cache aggressively.
                    .header("Cache-Control", "public, max-age=31536000, immutable")
                    .header("X-Content-Type-Options", "nosniff")
                    .header("Referrer-Policy", "no-referrer")
                    .build();
        }
    }

    /**
     * @return a best-effort content type for a bundled asset based on its extension, defaulting to
     * {@code application/octet-stream}.
     */
    static String contentType(String path) {
        String lower = path.toLowerCase(java.util.Locale.ROOT);
        if (lower.endsWith(".js") || lower.endsWith(".mjs")) return "text/javascript";
        if (lower.endsWith(".css")) return "text/css";
        if (lower.endsWith(".svg")) return "image/svg+xml";
        if (lower.endsWith(".png")) return "image/png";
        if (lower.endsWith(".jpg") || lower.endsWith(".jpeg")) return "image/jpeg";
        if (lower.endsWith(".gif")) return "image/gif";
        if (lower.endsWith(".ico")) return "image/x-icon";
        if (lower.endsWith(".woff2")) return "font/woff2";
        if (lower.endsWith(".woff")) return "font/woff";
        if (lower.endsWith(".ttf")) return "font/ttf";
        if (lower.endsWith(".json") || lower.endsWith(".map")) return "application/json";
        if (lower.endsWith(".html")) return "text/html";
        return MediaType.APPLICATION_OCTET_STREAM;
    }
}
