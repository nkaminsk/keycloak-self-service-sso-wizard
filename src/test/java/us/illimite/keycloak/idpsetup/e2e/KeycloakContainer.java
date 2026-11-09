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

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse.BodyHandlers;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.time.Duration;
import java.util.Comparator;
import java.util.List;
import java.util.stream.Stream;

/**
 * A real Keycloak server (the published {@value #KEYCLOAK_IMAGE} image) with this extension's freshly-built
 * provider JAR baked into {@code providers/} and {@code kc.sh build} run at image-build time - exactly how a
 * consumer deploys it. Runs in dev mode against embedded H2.
 * <p>
 * Driven through the {@code docker} CLI (not a Java Docker client) so it is robust against the Docker-Desktop /
 * docker-java named-pipe incompatibilities seen on some hosts: if {@code docker} runs, this runs.
 */
public class KeycloakContainer {

    private static final String KEYCLOAK_VERSION = requireKeycloakVersion();
    public static final String KEYCLOAK_IMAGE = "quay.io/keycloak/keycloak:" + KEYCLOAK_VERSION;
    public static final String IMAGE_TAG = "keycloak-self-service-sso-wizard-e2e:test";
    public static final String ADMIN = "admin";
    public static final int EXCHANGE_RATE_LIMIT = 1000;

    private String containerId;
    private int hostPort;

    public static boolean isDockerAvailable() {
        try {
            return ProcessRunner.run(List.of("docker", "version", "--format", "{{.Server.Version}}"), null,
                    Duration.ofSeconds(30)).exitCode() == 0;
        } catch (RuntimeException e) {
            return false;
        }
    }

    public void start() {
        String configuredImage = System.getProperty("keycloak.e2e.image");
        if (!usesPrebuiltImage(configuredImage)) {
            buildImage();
        }
        ProcessRunner.Result run = ProcessRunner.run(List.of("docker", "run", "-d", "--rm",
                "-p", "127.0.0.1:0:8080",
                "--add-host", "idp.example.com:127.0.0.1",
                "-e", "KC_BOOTSTRAP_ADMIN_USERNAME=" + ADMIN,
                "-e", "KC_BOOTSTRAP_ADMIN_PASSWORD=" + ADMIN,
                "-e", "KC_FEATURES=organization,admin-fine-grained-authz:v2",
                "-e", "KC_IDP_SETUP_ALLOW_REALM_WIDE_LINKS=true",
                "-e", "KC_IDP_SETUP_ALLOWED_HOSTS=idp.example.com",
                "-e", "KC_IDP_SETUP_RATE_LIMIT_HMAC_KEY=e2e-rate-limit-key-32-bytes-long!",
                // The whole suite runs with connection provisioning on; unit tests cover the feature-off paths.
                "-e", "KC_IDP_SETUP_PROVISIONING_ENABLED=true",
                "-e", "KC_SCIM_PROVISIONING_RATE_LIMIT_HMAC_KEY=e2e-scim-rate-limit-key-32-bytes!",
                "-e", "KC_IDP_SETUP_EXCHANGE_RATE_LIMIT=" + EXCHANGE_RATE_LIMIT,
                // The suite shares one remote address and deliberately sends bursts of session requests.
                "-e", "KC_IDP_SETUP_SESSION_RATE_LIMIT=1000",
                "-e", "KC_HTTP_RELATIVE_PATH=" + (relativePath().isEmpty() ? "/" : relativePath()),
                runImage(configuredImage), "start-dev", "--http-port=8080"), null, Duration.ofSeconds(60));
        if (run.exitCode() != 0) {
            throw new IllegalStateException("docker run failed:\n" + run.output());
        }
        containerId = run.output().trim();
        hostPort = resolveHostPort(containerId);
        waitUntilReady();
    }

    public void stop() {
        if (containerId != null) {
            try {
                Path evidence=Paths.get("target","parity-20261022","native-http-container.log");
                Files.createDirectories(evidence.getParent());
                Files.writeString(evidence,ProcessRunner.run(List.of("docker","logs","--tail","2000",containerId),
                        null,Duration.ofSeconds(30)).output());
            } catch(IOException | RuntimeException ignored) { /* Always release this owned disposable container. */ }
            ProcessRunner.run(List.of("docker", "rm", "-f", containerId), null, Duration.ofSeconds(60));
            containerId = null;
        }
    }

    public String baseUrl() {
        return "http://127.0.0.1:" + hostPort + relativePath();
    }

    private static String relativePath() {
        String path = System.getProperty("keycloak.e2e.relativePath", "");
        if (!path.matches("(?:/[A-Za-z0-9_-]+)*")) {
            throw new IllegalArgumentException("Invalid E2E relative path");
        }
        return path;
    }

    static boolean usesPrebuiltImage(String configuredImage) {
        return configuredImage != null && !configuredImage.isBlank();
    }

    static String runImage(String configuredImage) {
        return usesPrebuiltImage(configuredImage) ? configuredImage.trim() : IMAGE_TAG;
    }

    private static String requireKeycloakVersion() {
        String version = System.getProperty("keycloak.version");
        if (version == null || version.isBlank()) {
            throw new IllegalStateException("Missing keycloak.version test system property");
        }
        return version;
    }

    // ---------------------------------------------------------------------------------------------------------

    private void buildImage() {
        Path jar = locateProviderJar();
        Path context;
        try {
            context = Files.createTempDirectory("kc-e2e-build");
            Files.copy(jar, context.resolve("provider.jar"));
            Files.writeString(context.resolve("Dockerfile"), String.join("\n",
                    "FROM " + KEYCLOAK_IMAGE,
                    "ENV KC_FEATURES=organization,admin-fine-grained-authz:v2",
                    "COPY provider.jar /opt/keycloak/providers/provider.jar",
                    // Augment now so a broken provider fails the build (not a flaky startup).
                    "RUN /opt/keycloak/bin/kc.sh build",
                    ""));
        } catch (IOException e) {
            throw new IllegalStateException("could not prepare docker build context", e);
        }
        ProcessRunner.Result build = ProcessRunner.run(
                List.of("docker", "build", "-t", IMAGE_TAG, context.toString()), null, Duration.ofSeconds(600));
        if (build.exitCode() != 0) {
            throw new IllegalStateException("docker build failed:\n" + build.output());
        }
    }

    private int resolveHostPort(String id) {
        ProcessRunner.Result port = ProcessRunner.run(List.of("docker", "port", id, "8080/tcp"), null,
                Duration.ofSeconds(30));
        if (port.exitCode() != 0 || port.output().isBlank()) {
            throw new IllegalStateException("could not resolve mapped port:\n" + port.output());
        }
        // e.g. "127.0.0.1:54231" (possibly several lines) - take the last colon-separated token of the first line.
        String line = port.output().strip().split("\\R")[0].trim();
        return Integer.parseInt(line.substring(line.lastIndexOf(':') + 1).trim());
    }

    private void waitUntilReady() {
        HttpClient http = HttpClient.newHttpClient();
        URI url = URI.create(baseUrl() + "/realms/master/.well-known/openid-configuration");
        long deadline = System.nanoTime() + Duration.ofMinutes(4).toNanos();
        Exception last = null;
        while (System.nanoTime() < deadline) {
            try {
                int status = http.send(HttpRequest.newBuilder(url).GET().build(), BodyHandlers.discarding())
                        .statusCode();
                if (status == 200) {
                    return;
                }
            } catch (Exception e) {
                last = e;
            }
            sleep(2000);
        }
        throw new IllegalStateException("Keycloak did not become ready at " + url
                + "\nlast container logs:\n" + logs(), last);
    }

    private String logs() {
        return containerId == null ? "(no container)" : ProcessRunner.run(
                List.of("docker", "logs", "--tail", "60", containerId), null, Duration.ofSeconds(30)).output();
    }

    private static Path locateProviderJar() {
        Path target = Paths.get("target");
        try (Stream<Path> jars = Files.list(target)) {
            return jars
                    .filter(p -> {
                        String n = p.getFileName().toString();
                        return n.startsWith("keycloak-self-service-sso-wizard-") && n.endsWith(".jar")
                                && !n.contains("-sources") && !n.contains("-javadoc");
                    })
                    .max(Comparator.comparingLong(p -> p.toFile().lastModified()))
                    .orElseThrow(() -> new IllegalStateException(
                            "Provider jar not found in target/ - run `mvn package` before the E2E tests."));
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
    }

    private static void sleep(long millis) {
        try {
            Thread.sleep(millis);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IllegalStateException(e);
        }
    }

}
