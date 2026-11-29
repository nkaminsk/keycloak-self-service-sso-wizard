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
package us.illimite.keycloak.idpsetup.services.invitations;

import java.util.List;
import java.util.Set;
import java.util.stream.Collectors;

import jakarta.ws.rs.core.Response.Status;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;

import us.illimite.keycloak.idpsetup.errors.IdentityProviderSetupException;
import us.illimite.keycloak.idpsetup.models.api.CreateIdentityProviderSetupLinkRequest;
import us.illimite.keycloak.idpsetup.models.api.SetupLinkPurpose;
import us.illimite.keycloak.idpsetup.models.invitations.ConnectionPresentation;
import us.illimite.keycloak.idpsetup.models.invitations.IdentityProviderSetupLink;
import us.illimite.keycloak.idpsetup.models.profiles.EffectiveSetupPolicy;
import us.illimite.keycloak.idpsetup.models.profiles.SetupPolicy;
import us.illimite.keycloak.idpsetup.security.SetupLinkActor;
import us.illimite.keycloak.idpsetup.services.profiles.RealmMappingFields;
import us.illimite.keycloak.idpsetup.services.profiles.SetupProfileService;

/** Resolves the issuer's choices and freezes the effective profile onto a new invitation. */
final class InvitationPolicyService {
    private final KeycloakSession session;
    private final RealmModel realm;

    InvitationPolicyService(KeycloakSession session, RealmModel realm) {
        this.session = session;
        this.realm = realm;
    }

    int apply(IdentityProviderSetupLink link, CreateIdentityProviderSetupLinkRequest request,
            SetupLinkActor actor, String organizationName) {
        ConnectionPresentation presentation = presentation(link.getPurpose(), request.getConnectionDisplayName(),
                request.getShowOnLoginPage(), organizationName);
        link.setConnectionDisplayName(presentation.displayName());
        link.setShowOnLogin(presentation.showOnLoginPage());
        SetupLinkPurpose purpose = link.getPurpose();
        try {
            EffectiveSetupPolicy effective = new SetupProfileService(session, realm).resolveOrganizations(actor,
                    link.getOrganizationIds(), request.getProfileId(), request.getProfileRevision(),
                    requestedProtocols(link, request.getAllowedProviderTypes()), request.getExpirationSeconds(),
                    purpose != SetupLinkPurpose.PROVISION && request.isRequireTwoSuccessfulTests() ? Boolean.TRUE : null,
                    purpose);
            SetupPolicy policy = effective.policy();
            if (purpose == SetupLinkPurpose.MAINTAIN && (effective.profileId() == null
                    || policy.maintenanceCapabilities().isEmpty() || !policy.requireTwoSuccessfulTests()))
                throw new IllegalArgumentException("Maintenance requires an explicit tested profile");
            if (purpose != SetupLinkPurpose.PROVISION) {
                Set<String> allowed = policy.allowedProtocols().stream().map(Enum::name).collect(Collectors.toSet());
                List<String> permitted = link.getAllowedProviderTypes().stream().filter(allowed::contains).toList();
                if (permitted.isEmpty() || !policy.allowedProviderIds().containsAll(permitted.stream()
                        .map(type -> "generic-" + type).toList()))
                    throw new IllegalArgumentException("Invalid setup profile scope");
                link.setAllowedProviderTypes(permitted);
            }
            link.setProfileId(effective.profileId());
            link.setProfileRevision(effective.profileId() == null ? null : effective.profileRevision());
            link.setPolicySnapshotJson(effective.policySnapshotJson());
            link.setPolicyHash(effective.policyHash());
            link.setRequireTwoSuccessfulTests(purpose != SetupLinkPurpose.PROVISION && policy.requireTwoSuccessfulTests());
            return effective.ttlSeconds();
        } catch (SetupProfileService.ProfileNotFoundException e) {
            throw new IdentityProviderSetupException("not_found", "Setup profile is unavailable", Status.NOT_FOUND);
        } catch (RealmMappingFields.RequiredFieldUnavailable e) {
            throw new IdentityProviderSetupException("required_mapping_unavailable", e.getMessage(), Status.BAD_REQUEST);
        } catch (IllegalArgumentException e) {
            throw new IdentityProviderSetupException("bad_request", "Invalid setup profile or issuer override", Status.BAD_REQUEST);
        }
    }

    private static Set<SetupPolicy.Protocol> requestedProtocols(IdentityProviderSetupLink link, List<String> requested) {
        if (link.getPurpose() == SetupLinkPurpose.PROVISION) return null;
        if (requested != null && !requested.isEmpty()) {
            return requested.stream().map(SetupPolicy.Protocol::valueOf).collect(Collectors.toSet());
        }
        if (link.getPurpose() == SetupLinkPurpose.ROTATE_CREDENTIALS) {
            return Set.of(SetupPolicy.Protocol.valueOf(link.getAllowedProviderTypes().get(0)));
        }
        return null;
    }

    static ConnectionPresentation presentation(SetupLinkPurpose purpose, String displayName, Boolean showOnLoginPage,
            String organizationName) {
        if (purpose != SetupLinkPurpose.CREATE) {
            if (displayName != null || showOnLoginPage != null)
                throw new IdentityProviderSetupException("presentation_unsupported",
                        "Only new-connection links set a display name or login-page button", Status.BAD_REQUEST);
            return new ConnectionPresentation(null, false);
        }
        String name;
        if (displayName != null) {
            name = displayName.strip();
            if (!validDisplayName(name)) throw new IdentityProviderSetupException("invalid_display_name",
                    "Use a display name of 1 to 80 characters of plain text", Status.BAD_REQUEST);
        } else {
            name = organizationName != null && validDisplayName(organizationName.strip())
                    ? organizationName.strip() : null;
        }
        return new ConnectionPresentation(name, Boolean.TRUE.equals(showOnLoginPage));
    }

    private static boolean validDisplayName(String name) {
        if (name == null || name.isEmpty() || name.length() > 80) return false;
        return name.codePoints().noneMatch(c -> Character.isISOControl(c) || Character.getType(c) == Character.FORMAT
                || c == '<' || c == '>');
    }
}
