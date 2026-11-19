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
package us.illimite.keycloak.idpsetup.representations;

/**
 * Session-scoped response with the callback to register and the POST endpoint for starting sign-in tests.
 */
public class IdentityProviderSetupDraftResponse {

    private String aliasDisplayName;
    private String startTestUrl;
    /**
     * The broker callback URL (SAML assertion consumer service / OIDC redirect URI) the external administrator
     * must register with their identity provider before the connection will work.
     */
    private String redirectUri;
    private IdentityProviderSetupStatus status;
    private long draftRevision;

    public long getDraftRevision() { return draftRevision; }
    public void setDraftRevision(long value) { draftRevision = value; }

    public String getAliasDisplayName() {
        return aliasDisplayName;
    }

    public void setAliasDisplayName(String aliasDisplayName) {
        this.aliasDisplayName = aliasDisplayName;
    }

    public boolean isTestAvailable() {
        return startTestUrl != null;
    }

    public String getStartTestUrl() { return startTestUrl; }
    public void setStartTestUrl(String url) { startTestUrl = url; }

    public String getRedirectUri() {
        return redirectUri;
    }

    public void setRedirectUri(String redirectUri) {
        this.redirectUri = redirectUri;
    }

    public IdentityProviderSetupStatus getStatus() {
        return status;
    }

    public void setStatus(IdentityProviderSetupStatus status) {
        this.status = status;
    }
}
