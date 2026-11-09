# Independent provider image; build the checked-in owner UI and JAR before this step.
ARG KEYCLOAK_VERSION=26.8.2
FROM quay.io/keycloak/keycloak:${KEYCLOAK_VERSION}
ARG KEYCLOAK_DB=postgres
ARG KEYCLOAK_HTTP_RELATIVE_PATH=/
ARG PROVIDER_VERSION=1.0.0-SNAPSHOT
COPY target/keycloak-scim-provisioning-${PROVIDER_VERSION}.jar /opt/keycloak/providers/keycloak-scim-provisioning.jar
ENV KC_DB=${KEYCLOAK_DB} \
    KC_HTTP_RELATIVE_PATH=${KEYCLOAK_HTTP_RELATIVE_PATH} \
    KC_HEALTH_ENABLED=true \
    KC_METRICS_ENABLED=true \
    KC_FEATURES=organization,admin-fine-grained-authz:v2 \
    KC_IDP_SETUP_PROVISIONING_ENABLED=true
RUN /opt/keycloak/bin/kc.sh build
