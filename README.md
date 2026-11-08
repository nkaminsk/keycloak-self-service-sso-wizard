# SSO Setup Links

`keycloak-self-service-sso-wizard` is a standalone Keycloak extension for customer-managed OIDC and SAML connection setup.

An authorized administrator creates a temporary invitation scoped to one realm and, optionally, one or more organizations. The customer registers an application at their identity provider, enters its configuration, maps claims, tests sign-in and activates the connection. They do not receive Keycloak administrator access.

The extension includes:

- Scoped invitations for new connections and permitted updates to existing connections.
- OIDC discovery and SAML metadata import, with manual configuration alternatives.
- Optional required two-sign-in confirmation using the same provider account ID.
- Instance and realm profiles, completion links, activity history and optional notifications.
- Searchable, paged invitation and connection lists, plus an illustrated user guide.

Keycloak continues to manage accounts, sessions, organizations and access policies. The supported baseline is **Keycloak 26.8.2**. The extension uses private Keycloak SPIs; qualify version changes before deploying them.

## Install

Download `keycloak-self-service-sso-wizard-1.0.0.jar` from [Releases](https://github.com/nkaminsk/keycloak-self-service-sso-wizard/releases), or build it with JDK 21 or later:

```sh
./mvnw clean package
```

On Windows, use `mvnw.cmd`. Both frontend bundles are included; Node.js is needed only to change or rebuild them.

Copy the downloaded JAR, or `target/keycloak-self-service-sso-wizard-1.0.0.jar` from a source build, into Keycloak's `providers/` directory. Run `kc.sh build` and start Keycloak with your deployment configuration. Install one copy of the extension.

Open `https://YOUR-KEYCLOAK/realms/master/idp-setup/admin` using your existing instance administrator account, or `/realms/YOUR-REALM/idp-setup/admin` for realm administration. The extension has its own panel. The **User guide** link opens the bundled instructions.

See [installation](docs/installation.md) for HTTPS, shared rate limits, optional Organizations and notifications.

## Documentation

| Task | Guide |
| --- | --- |
| Issue an invitation or complete OIDC/SAML setup | [User guide](docs/user-guide.md) |
| Install and configure the extension | [Installation](docs/installation.md) |
| Create and manage invitations from a backend | [API](docs/api.md) |
| Build and run checks | [Development](docs/development.md) |
| Review trust boundaries and report vulnerabilities | [Security](SECURITY.md) |

The bundled user guide contains current screenshots and field explanations. The [public walkthrough](https://nkaminsk.dev/keycloak-sso/) demonstrates the same customer journey using synthetic data.

## Local development

See [development](docs/development.md) for local setup, checks and native sign-in tests.

## License

[Apache License 2.0](LICENSE). Bundled frontend dependency notices are included in the provider JAR.
