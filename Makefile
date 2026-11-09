ifeq ($(OS),Windows_NT)
    MVNW := .\mvnw.cmd
else
    MVNW := ./mvnw
endif

.DEFAULT_GOAL := help
.PHONY: help unit package verify-ui verify browser up down

help:
	@echo "make unit       Java unit tests"
	@echo "make package    Build the provider JAR"
	@echo "make verify-ui  Verify and rebuild the frontend bundles"
	@echo "make verify     Frontend, boundary and Java checks"
	@echo "make browser    Native Chromium/Firefox sign-in checks (Docker required)"
	@echo "make up         Start local Keycloak/PostgreSQL on localhost:8088"
	@echo "make down       Stop local stack, preserving its database"

unit:
	$(MVNW) test

package:
	$(MVNW) clean package

verify-ui:
	cd ui && npm ci && npm run verify
	cd admin-ui && npm ci && npm run verify
	cd addons/scim/admin-ui && npm ci && npm run verify
	node --test scripts/check-generated-bundles.test.mjs scripts/check-distribution.test.mjs scripts/write-ui-notices.test.mjs scripts/fixture-mailbox.test.mjs
	node scripts/check-generated-bundles.mjs src/main/resources/idp-setup-ui src/main/resources/idp-setup-admin-ui src/main/resources/META-INF/third-party addons/scim/src/main/resources/scim-provisioning-admin-ui addons/scim/src/main/resources/META-INF/third-party

verify: verify-ui
	node --test scripts/check-layer-boundaries.test.mjs
	node scripts/check-layer-boundaries.mjs
	$(MVNW) clean package
	node scripts/check-distribution.mjs target/keycloak-self-service-sso-wizard-1.0.0-SNAPSHOT.jar

browser:
	cd browser-tests && npm ci && npm test -- --project=chromium --project=firefox

up: package
	docker compose up --build -d

down:
	docker compose down
