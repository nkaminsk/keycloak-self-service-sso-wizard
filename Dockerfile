# Official Keycloak image with the self-service IdP provider baked in.
#
# Prerequisite: build the provider jar first so target/ contains it:
#     ./mvnw clean package        (Linux/macOS)
#     .\mvnw.cmd clean package     (Windows)
#
# Why bake the jar and run `kc.sh build`: this extension contributes JAX-RS
# routes, SPI factories, a JPA entity and an event listener. Keycloak only wires
# those in during its augmentation step (`kc.sh build`), so the jar must already
# be in providers/ before that runs - dropping a jar into a running server is not
# enough. Running the build here also means a broken provider fails the image
# build instead of failing at startup. This mirrors exactly what the E2E suite
# does (see src/test/.../e2e/KeycloakContainer.java).

# Supported baseline. Override only for an intentional compatibility test, for
# example: docker build --build-arg KEYCLOAK_VERSION=26.8.2 .
ARG KEYCLOAK_VERSION=26.8.2
FROM quay.io/keycloak/keycloak:${KEYCLOAK_VERSION}
ARG KEYCLOAK_HTTP_RELATIVE_PATH=/
ARG KEYCLOAK_DB=postgres
ARG KEYCLOAK_FEATURES=organization,admin-fine-grained-authz:v2
ARG PROVIDER_VERSION=1.0.0-SNAPSHOT
ARG IDP_SETUP_PROVISIONING=false

COPY target/keycloak-self-service-sso-wizard-${PROVIDER_VERSION}.jar /opt/keycloak/providers/keycloak-self-service-sso-wizard.jar

# Build-time options baked into the optimized image so `start --optimized` boots
# without re-augmenting. The compose stack runs against Postgres; override at
# build time (e.g. --build-arg) if you target a different database.
ENV KC_DB=${KEYCLOAK_DB} \
    KC_HTTP_RELATIVE_PATH=${KEYCLOAK_HTTP_RELATIVE_PATH} \
    KC_HEALTH_ENABLED=true \
    KC_METRICS_ENABLED=true \
    KC_FEATURES=${KEYCLOAK_FEATURES} \
    KC_IDP_SETUP_PROVISIONING_ENABLED=${IDP_SETUP_PROVISIONING}

RUN /opt/keycloak/bin/kc.sh build
