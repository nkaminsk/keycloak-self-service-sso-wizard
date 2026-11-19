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

import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpRequest.BodyPublishers;
import java.net.http.HttpResponse;
import java.net.http.HttpHeaders;
import java.net.http.HttpResponse.BodyHandlers;
import java.nio.charset.StandardCharsets;
import java.util.Map;
import java.util.stream.Collectors;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;

/** Tiny JSON-over-HTTP helper for the E2E tests (java.net.http + Jackson, no extra deps). */
class Rest {

    private static final ObjectMapper MAPPER = new ObjectMapper();

    private final HttpClient http = HttpClient.newHttpClient();
    private final String baseUrl;

    Rest(String baseUrl) {
        this.baseUrl = baseUrl;
    }

    static final class Resp {
        final int status;
        final String body;
        final HttpHeaders headers;

        Resp(int status, String body, HttpHeaders headers) {
            this.status = status;
            this.body = body;
            this.headers = headers;
        }

        String header(String name) {
            var values = headers.allValues(name);
            return values.isEmpty() ? null : String.join(",", values);
        }

        JsonNode json() {
            try {
                return MAPPER.readTree(body);
            } catch (Exception e) {
                throw new RuntimeException("Not JSON: " + body, e);
            }
        }
    }

    String adminToken() {
        return tokenFor(KeycloakContainer.ADMIN, KeycloakContainer.ADMIN);
    }

    String tokenFor(String username, String password) {
        String form = formEncode(Map.of(
                "grant_type", "password",
                "client_id", "admin-cli",
                "username", username,
                "password", password));
        Resp r = send(HttpRequest.newBuilder(uri("/realms/master/protocol/openid-connect/token"))
                .header("Content-Type", "application/x-www-form-urlencoded")
                .POST(BodyPublishers.ofString(form)).build());
        if (r.status != 200) {
            throw new IllegalStateException("token failed for " + username + ": " + r.status + " " + r.body);
        }
        return r.json().get("access_token").asText();
    }

    Resp get(String path, String token) {
        return send(auth(HttpRequest.newBuilder(uri(path)), token).GET().build());
    }

    Resp postJson(String path, String token, String json) {
        return postJson(path, token, json, Map.of());
    }

    Resp postJson(String path, String token, String json, Map<String, String> headers) {
        HttpRequest.Builder request = auth(HttpRequest.newBuilder(uri(path)), token)
                .header("Content-Type", "application/json");
        headers.forEach(request::header);
        return send(request.POST(json == null ? BodyPublishers.noBody() : BodyPublishers.ofString(json)).build());
    }

    Resp get(String path, String token, Map<String, String> headers) {
        HttpRequest.Builder request = auth(HttpRequest.newBuilder(uri(path)), token);
        headers.forEach(request::header);
        return send(request.GET().build());
    }

    Resp putJson(String path, String token, String json) {
        return putJson(path, token, json, Map.of());
    }

    Resp putJson(String path, String token, String json, Map<String, String> headers) {
        var request = auth(HttpRequest.newBuilder(uri(path)), token).header("Content-Type", "application/json");
        headers.forEach(request::header);
        return send(request.PUT(json == null ? BodyPublishers.noBody() : BodyPublishers.ofString(json)).build());
    }

    Resp postBytes(String path, String token, String contentType, byte[] bytes) {
        return send(auth(HttpRequest.newBuilder(uri(path)), token).header("Content-Type", contentType)
                .POST(BodyPublishers.ofByteArray(bytes)).build());
    }

    /** A SCIM request with the connection's bearer token (null body for reads). */
    Resp scim(String method, String path, String token, String json) {
        HttpRequest.Builder request = auth(HttpRequest.newBuilder(uri(path)), token).header("Accept", "application/scim+json");
        if (json != null) request.header("Content-Type", "application/scim+json");
        return send(request.method(method, json == null ? BodyPublishers.noBody() : BodyPublishers.ofString(json)).build());
    }

    Resp delete(String path, String token) {
        return send(auth(HttpRequest.newBuilder(uri(path)), token).DELETE().build());
    }

    static String json(Object value) {
        try {
            return MAPPER.writeValueAsString(value);
        } catch (Exception e) {
            throw new RuntimeException(e);
        }
    }

    private HttpRequest.Builder auth(HttpRequest.Builder b, String token) {
        return token == null ? b : b.header("Authorization", "Bearer " + token);
    }

    private URI uri(String path) {
        return URI.create(baseUrl + path);
    }

    Resp send(HttpRequest request) {
        try {
            HttpResponse<String> resp = http.send(request, BodyHandlers.ofString(StandardCharsets.UTF_8));
            return new Resp(resp.statusCode(), resp.body(), resp.headers());
        } catch (Exception e) {
            throw new RuntimeException(e);
        }
    }

    static String formEncode(Map<String, String> params) {
        return params.entrySet().stream()
                .map(e -> encode(e.getKey()) + "=" + encode(e.getValue()))
                .collect(Collectors.joining("&"));
    }

    private static String encode(String value) {
        return URLEncoder.encode(value, StandardCharsets.UTF_8);
    }
}
