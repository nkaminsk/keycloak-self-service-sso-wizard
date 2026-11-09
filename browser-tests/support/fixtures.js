import { test as base, expect } from '@playwright/test';
import { randomUUID } from 'node:crypto';
import { startStack, adminPassword } from './stack.js';

export { expect };
export const password = 'local-fixture-user-only';
export const persistent = 'urn:oasis:names:tc:SAML:2.0:nameid-format:persistent';
export const transient = 'urn:oasis:names:tc:SAML:2.0:nameid-format:transient';

export class Fixture {
  constructor(stack) {
    this.stack = stack; this.base = stack.base;
    const suffix = randomUUID().slice(0, 8);
    this.realm = `browser-${suffix}`; this.idpRealm = `fixture-${suffix}`;
    this.links = `/admin/realms/${this.realm}/idp-setup-links`;
    this.wizard = `${this.base}/realms/${this.realm}/idp-setup`;
    this.admin = `${this.wizard}/admin`;
  }
  async call(path, { method = 'GET', data, token = this.token, status = 200, headers = {} } = {}) {
    const expiring = value => value && JSON.parse(Buffer.from(value.split('.')[1], 'base64url')).exp < Date.now() / 1000 + 15;
    if (token && token === this.token && expiring(token)) {
      this.token = await this.loginToken('master', 'admin', adminPassword);
      token = this.token;
    } else if (token && token === this.delegatedToken && expiring(token)) {
      this.delegatedToken = await this.loginToken(this.realm, 'issuer', password);
      token = this.delegatedToken;
    }
    const response = await fetch(this.base + path, { method, signal: AbortSignal.timeout(15_000), headers: {
      ...(token ? { Authorization: `Bearer ${token}` } : {}),
      ...(data === undefined ? {} : { 'Content-Type': 'application/json' }), ...headers,
    }, body: data === undefined ? undefined : JSON.stringify(data) });
    expect(response.status, `${method} ${path}`).toBe(status);
    return response.status === 204 || response.headers.get('content-length') === '0' ? undefined
      : response.json();
  }
  async loginToken(realm, username, pass, client = 'admin-cli') {
    const response = await fetch(`${this.base}/realms/${realm}/protocol/openid-connect/token`, {
      method: 'POST', signal: AbortSignal.timeout(15_000), headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({ grant_type: 'password', client_id: client, username, password: pass }),
    });
    expect(response.status, 'fixture token').toBe(200);
    return (await response.json()).access_token;
  }
  async user(realm, username, email, attributes = {}) {
    await this.call(`/admin/realms/${realm}/users`, { method: 'POST', status: 201, data: {
      username, email, firstName: 'Fixture', lastName: 'Person', emailVerified: true, enabled: true,
      attributes, credentials: [{ type: 'password', value: password, temporary: false }],
    } });
    return (await this.call(`/admin/realms/${realm}/users?username=${username}&exact=true`))[0];
  }
  async client(realm, data) {
    await this.call(`/admin/realms/${realm}/clients`, { method: 'POST', status: 201, data });
    return (await this.call(`/admin/realms/${realm}/clients?clientId=${encodeURIComponent(data.clientId)}`))[0];
  }
  async init({ organizations = true, setupProfiles = true } = {}) {
    this.token = await this.loginToken('master', 'admin', adminPassword);
    await this.call('/admin/realms', { method: 'POST', status: 201, data: {
      realm: this.realm, enabled: true, sslRequired: 'none', organizationsEnabled: organizations,
      adminPermissionsEnabled: true, registrationAllowed: false,
      smtpServer: { host: 'mail', port: '2525', from: 'fixture@example.test', auth: 'false', ssl: 'false', starttls: 'false' },
    } });
    await this.call('/admin/realms', { method: 'POST', status: 201, data: {
      realm: this.idpRealm, enabled: true, sslRequired: 'none', registrationAllowed: false,
      attributes: { frontendUrl: this.base },
    } });
    if (organizations) {
    for (const name of ['Acme', 'Other']) {
      await this.call(`/admin/realms/${this.realm}/organizations`, { method: 'POST', status: 201, data: {
        name, alias: name.toLowerCase(), enabled: true, domains: [{ name: `${name.toLowerCase()}.example` }],
      } });
    }
    const orgs = await this.call(`/admin/realms/${this.realm}/organizations`);
    this.org = orgs.find(o => o.alias === 'acme'); this.other = orgs.find(o => o.alias === 'other');
    }
    await this.call(`/admin/realms/${this.realm}/roles`, { method: 'POST', status: 201, data: { name: 'manage-idp-setup-links' } });
    this.role = await this.call(`/admin/realms/${this.realm}/roles/manage-idp-setup-links`);
    this.delegated = await this.user(this.realm, 'issuer', 'issuer@acme.example');
    await this.call(`/admin/realms/${this.realm}/users/${this.delegated.id}/role-mappings/realm`, {
      method: 'POST', status: 204, data: [this.role],
    });
    if (organizations) {
    const permClient = (await this.call(`/admin/realms/${this.realm}/clients?clientId=admin-permissions`))[0];
    const authz = `/admin/realms/${this.realm}/clients/${permClient.id}/authz/resource-server`;
    const policy = await this.call(`${authz}/policy/user`, { method: 'POST', status: 201, data: {
      name: 'fixture issuer', type: 'user', logic: 'POSITIVE', decisionStrategy: 'UNANIMOUS', users: [this.delegated.id],
    } });
    await this.call(`${authz}/permission/scope`, { method: 'POST', status: 201, data: {
      name: 'fixture organization', type: 'scope', logic: 'POSITIVE', decisionStrategy: 'UNANIMOUS',
      resourceType: 'Organizations', resources: [this.org.id], scopes: ['manage', 'view'], policies: [policy.id],
    } });
    }
    this.delegatedToken = await this.loginToken(this.realm, 'issuer', password);
    for (const [realm, name] of [[this.realm, 'fixtureProfile'], [this.idpRealm, 'employeeId']]) {
      const profile = await this.call(`/admin/realms/${realm}/users/profile`);
      profile.attributes.push({ name, displayName: name, permissions: { view: ['admin', 'user'], edit: ['admin'] },
        ...(name === 'employeeId' ? { multivalued: true } : {}) });
      await this.call(`/admin/realms/${realm}/users/profile`, { method: 'PUT', data: profile });
    }
    if (setupProfiles) {
      await this.call(`${this.links}/profiles/settings/mapping-fields`, { method: 'PUT', status: 204,
        data: { approvedMappingFields: ['fixtureProfile'] } });
    }
    this.fixtureUser = await this.user(this.idpRealm, 'fixture-user', 'person@acme.example', { employeeId: ['employee-001'] });
    this.secondUser = await this.user(this.idpRealm, 'second-user', 'other@acme.example', { employeeId: ['employee-002'] });
    const issuer = `${this.base}/realms/${this.idpRealm}`;
    this.oidcClient = await this.client(this.idpRealm, {
      clientId: 'fixture-oidc', protocol: 'openid-connect', enabled: true, publicClient: false,
      secret: 'fixture-client-secret', standardFlowEnabled: true, redirectUris: [], defaultClientScopes: ['profile', 'email'],
    });
    const internal = `http://127.0.0.1:8080${this.stack.path}/realms/${this.idpRealm}/protocol/openid-connect`;
    this.oidc = { issuer, authorizationUrl: `${issuer}/protocol/openid-connect/auth`,
      tokenUrl: `${internal}/token`, userInfoUrl: `${internal}/userinfo`, jwksUrl: `${internal}/certs`,
      clientId: 'fixture-oidc', clientSecret: 'fixture-client-secret' };
    this.samlClient = await this.client(this.idpRealm, {
      clientId: `${this.base}/realms/${this.realm}`, protocol: 'saml', enabled: true, redirectUris: [],
      attributes: { 'saml.assertion.signature': 'true', 'saml.server.signature': 'true',
        'saml.signature.algorithm': 'RSA_SHA256', 'saml_name_id_format': 'persistent',
        'saml_force_name_id_format': 'true', 'saml.authnstatement': 'true', 'saml.force.post.binding': 'true',
        'saml.client.signature': 'false', 'saml.server.signature.keyinfo.ext': 'true' },
      protocolMappers: [
        ...['email', 'firstName', 'lastName'].map(field => ({ name: field, protocol: 'saml',
          protocolMapper: 'saml-user-property-mapper', config: { 'user.attribute': field,
            'attribute.name': field, 'friendly.name': field, 'attribute.nameformat': 'Basic' } })),
        { name: 'immutable employee ID', protocol: 'saml', protocolMapper: 'saml-user-attribute-mapper',
          config: { 'user.attribute': 'employeeId', 'attribute.name': 'urn:fixture:employee',
            'friendly.name': 'employeeId', 'attribute.nameformat': 'Basic' } },
      ],
    });
    const descriptor = await (await fetch(`${issuer}/protocol/saml/descriptor`)).text();
    const cert = descriptor.match(/<(?:\w+:)?X509Certificate[^>]*>([^<]+)</)[1].replace(/\s/g, '');
    this.saml = { entityId: issuer, singleSignOnServiceUrl: `${issuer}/protocol/saml`,
      signingCertificates: [cert], nameIdPolicyFormat: persistent };
    this.appClient = await this.client(this.realm, { clientId: 'fixture-app', protocol: 'openid-connect',
      publicClient: true, standardFlowEnabled: true, redirectUris: [`${this.base}/app-callback`],
      defaultClientScopes: ['profile', 'email'] });
    // Avoid profile prompts obscuring the federation-account assertions.
    const flows = await this.call(`/admin/realms/${this.realm}/authentication/flows`);
    const flow = flows.find(f => f.alias === 'first broker login');
    const executions = await this.call(`/admin/realms/${this.realm}/authentication/flows/${encodeURIComponent(flow.alias)}/executions`);
    const review = executions.find(e => e.providerId === 'idp-review-profile');
    if (review) await this.call(`/admin/realms/${this.realm}/authentication/flows/${encodeURIComponent(flow.alias)}/executions`, {
      method: 'PUT', status: 204, data: { ...review, requirement: 'DISABLED' },
    });
  }
  async dispose() {
    // Long-running negative browser cases can outlive the short native admin access token.
    this.token = await this.loginToken('master', 'admin', adminPassword);
    for (const realm of [this.realm, this.idpRealm]) await this.call(`/admin/realms/${realm}`, { method: 'DELETE', status: 204 });
  }
  async issue(provider = 'oidc', extra = {}) {
    return this.call(this.links, { method: 'POST', status: 201, token: this.org ? this.delegatedToken : this.token,
      data: { ...(this.org ? { organizationId: this.org.id } : {}), allowedProviderTypes: [provider],
        expirationSeconds: 3600, requireTwoSuccessfulTests: true, ...extra } });
  }
  async mappingProfile() {
    const source = (oidc, saml) => ({ oidc: { kind: 'OIDC_CLAIM', name: oidc },
      saml: { kind: 'SAML_ATTRIBUTE_NAME', name: saml } });
    const rules = [['email', 'Email', 'email', 'email'], ['firstName', 'First name', 'given_name', 'firstName'],
      ['lastName', 'Last name', 'family_name', 'lastName'], ['username', 'Username', 'preferred_username', 'email'],
      ['fixtureProfile', 'Fixture profile', 'given_name', 'urn:fixture:employee']];
    return this.call(`${this.links}/profiles`, { method: 'POST', status: 201, data: {
      name: 'Explicit fixture mappings', policy: {
        schemaVersion: 1, allowedProtocols: ['oidc', 'saml'], allowedProviderIds: ['generic-oidc', 'generic-saml'],
        allowedOidcAuthMethods: ['client_secret_post', 'client_secret_basic'], defaultTtlSeconds: 604800, maxTtlSeconds: 2592000,
        requireTwoSuccessfulTests: true, allowDraftCorrections: true,
        mappings: rules.map(([target, label, oidc, saml]) => ({ id: target, label, target,
          required: false, sourceEditable: true, defaultSourceByProtocol: source(oidc, saml) })),
        branding: { name: 'Fixture enterprise', logoAssetId: null, accent: '#006D77' },
        completion: { supportUrl: null, returnUrl: null }, maintenanceCapabilities: [],
        domains: { verificationRequired: false, routingPublicationAllowed: false },
      },
    } });
  }
  async pin(provider, redirectUri) {
    const client = provider === 'oidc' ? this.oidcClient : this.samlClient;
    const current = await this.call(`/admin/realms/${this.idpRealm}/clients/${client.id}`);
    const callbacks = [...new Set([...current.redirectUris, redirectUri])];
    const attributes = { ...current.attributes };
    if (provider === 'saml') attributes['saml_assertion_consumer_url_post'] = redirectUri;
    await this.call(`/admin/realms/${this.idpRealm}/clients/${client.id}`, { method: 'PUT', status: 204,
      data: { ...current, redirectUris: callbacks, attributes } });
  }
  async honorSamlResponseBinding() {
    const path = `/admin/realms/${this.idpRealm}/clients/${this.samlClient.id}`;
    const current = await this.call(path);
    // Opt in for request-contract tests; existing native-target rotation fixtures keep their owner policy.
    await this.call(path, { method: 'PUT', status: 204, data: { ...current,
      attributes: { ...current.attributes, 'saml.force.post.binding': 'false' } } });
  }
  async providers() { return this.call(`/admin/realms/${this.realm}/identity-provider/instances`); }
  async users() { return this.call(`/admin/realms/${this.realm}/users?max=100&briefRepresentation=false`); }
  async federation() {
    const users = await this.users();
    return Promise.all(users.map(async u => ({ user: u, links: await this.call(
      `/admin/realms/${this.realm}/users/${u.id}/federated-identity`) })));
  }
}

export const test = base.extend({
  sessionIdleSeconds: [1800, { scope: 'worker', option: true }],
  stack: [async ({ sessionIdleSeconds }, use, workerInfo) => {
    const stack = await startStack({ sessionIdleSeconds });
    console.log(`Candidate ${stack.image}; browser ${workerInfo.project.name || 'chromium'}; optimized/${process.env.IDP_BROWSER_DB || 'postgres'}; ${stack.project}`);
    try { await use(stack); } finally { await stack.stop(); }
  }, { scope: 'worker', timeout: 600_000 }],
  f: async ({ stack }, use) => {
    const fixture = new Fixture(stack);
    try { await fixture.init(); await use(fixture); } finally { if (fixture.token) await fixture.dispose(); }
  },
});
