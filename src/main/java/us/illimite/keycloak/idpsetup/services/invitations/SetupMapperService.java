package us.illimite.keycloak.idpsetup.services.invitations;

import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.stream.Collectors;

import jakarta.ws.rs.core.Response.Status;

import org.keycloak.broker.oidc.OIDCIdentityProviderFactory;
import org.keycloak.broker.oidc.mappers.AbstractClaimMapper;
import org.keycloak.broker.saml.SAMLIdentityProviderFactory;
import org.keycloak.broker.saml.mappers.UserAttributeMapper;
import org.keycloak.broker.saml.mappers.UsernameTemplateMapper;
import org.keycloak.models.IdentityProviderMapperModel;
import org.keycloak.models.IdentityProviderMapperSyncMode;
import org.keycloak.models.IdentityProviderModel;
import org.keycloak.models.IdentityProviderStorageProvider;
import org.keycloak.models.KeycloakSession;

import us.illimite.keycloak.idpsetup.errors.IdentityProviderSetupException;
import us.illimite.keycloak.idpsetup.models.api.IdentityProviderSetupDraftRequest.SetupMapper;
import us.illimite.keycloak.idpsetup.models.profiles.MappingSourceNames;
import us.illimite.keycloak.idpsetup.models.profiles.SetupPolicy;
import us.illimite.keycloak.idpsetup.models.profiles.SetupPolicy.MappingRule;
import us.illimite.keycloak.idpsetup.models.profiles.SetupPolicy.SourceKind;
import us.illimite.keycloak.idpsetup.services.protocols.MaintenanceDelta;

/** Creates draft mappers and applies the tested, profile-authorized source changes to live mappers. */
final class SetupMapperService {
    private final KeycloakSession session;

    SetupMapperService(KeycloakSession session) {
        this.session = session;
    }

    /** Read native rows directly after locking. Writes use the regular provider for cache invalidation. */
    private List<IdentityProviderMapperModel> nativeMappers(String alias) {
        return session.getProvider(IdentityProviderStorageProvider.class, "jpa").getMappersByAliasStream(alias).toList();
    }

    /** Check every profile rule, then index the native mappers authorized by this maintenance plan. */
    Map<String, IdentityProviderMapperModel> validateManagedMappers(
            IdentityProviderModel provider, SetupPolicy policy, MaintenanceDelta.Plan plan) {
        var existing = nativeMappers(provider.getAlias());
        String protocol = provider.getProviderId();
        MaintenanceDelta.profileMappers(policy, protocol, existing);
        Map<String, IdentityProviderMapperModel> selected = new HashMap<>();
        for (var mapper : existing) {
            if (MaintenanceDelta.managedMapper(mapper, policy, protocol, plan.mapperNames())) {
                selected.put(mapper.getName(), mapper);
            }
        }
        return selected;
    }

    void replaceMaintenanceMappers(IdentityProviderModel provider, List<SetupMapper> submitted,
            SetupPolicy policy, MaintenanceDelta.Plan plan) {
        if (plan.mapperNames().isEmpty()) return;
        var original = validateManagedMappers(provider, policy, plan);
        String protocol = provider.getProviderId();
        for (var selection : submitted) {
            MappingRule rule = MaintenanceDelta.ruleFor(policy, selection.getUserAttribute());
            var existing = original.get(rule.id());
            if (existing == null) {
                createDefaultMappers(provider.getAlias(), protocol, List.of(selection), policy, true);
            } else {
                var source = sourceConfig(protocol, sourceKind(selection, rule, protocol), selection.getAttributeName());
                updateSource(existing, protocol, source);
            }
        }
    }

    void applyMaintenanceMappers(IdentityProviderModel target, IdentityProviderModel draft,
            SetupPolicy policy, MaintenanceDelta.Plan plan, Map<String, IdentityProviderMapperModel> managedTargetMappers) {
        if (plan.mapperNames().isEmpty()) return;
        validateManagedMappers(draft, policy, plan);
        var replacements = session.identityProviders().getMappersByAliasStream(draft.getAlias())
                .filter(mapper -> MaintenanceDelta.managedMapper(mapper, policy, draft.getProviderId(), plan.mapperNames()))
                .toList();
        Set<String> replacementNames = replacements.stream().map(IdentityProviderMapperModel::getName).collect(Collectors.toSet());
        if (!replacementNames.equals(plan.mapperNames())) {
            throw new IdentityProviderSetupException("conflict", "Tested profile mappings changed", Status.CONFLICT);
        }
        for (var replacement : replacements) {
            var existing = managedTargetMappers.get(replacement.getName());
            if (existing == null) {
                cloneMapper(replacement, target.getAlias());
            } else {
                updateSource(existing, target.getProviderId(), replacement.getConfig());
            }
        }
    }

    private void updateSource(IdentityProviderMapperModel existing, String protocol, Map<String, String> source) {
        existing.setConfig(MaintenanceDelta.mapperSourceConfig(protocol, existing.getConfig(), source));
        session.identityProviders().updateMapper(existing);
    }

    void cloneMappers(String sourceAlias, String draftAlias) {
        for (var mapper : nativeMappers(sourceAlias)) {
            cloneMapper(mapper, draftAlias);
        }
    }

    private void cloneMapper(IdentityProviderMapperModel existing, String alias) {
        var copy = new IdentityProviderMapperModel();
        copy.setName(existing.getName());
        copy.setIdentityProviderAlias(alias);
        copy.setIdentityProviderMapper(existing.getIdentityProviderMapper());
        copy.setConfig(new HashMap<>(existing.getConfig()));
        session.identityProviders().createMapper(copy);
    }

    void createDefaultMappers(String alias, String protocol, List<SetupMapper> mappers, SetupPolicy policy, boolean explicitProfile) {
        if (mappers == null || mappers.isEmpty()) return;
        boolean saml = SAMLIdentityProviderFactory.PROVIDER_ID.equals(protocol);
        if (!saml && !OIDCIdentityProviderFactory.PROVIDER_ID.equals(protocol)) return;
        if (saml && mappers.stream().filter(mapper -> "username".equalsIgnoreCase(mapper.getUserAttribute())).count() > 1) {
            throw new IdentityProviderSetupException("bad_request", "Only one local username mapping is allowed", Status.BAD_REQUEST);
        }
        var rules = explicitProfile ? policy.allMappings() : policy.additionalMappings();
        for (var mapper : mappers) {
            String source = mapper.getAttributeName();
            String target = mapper.getUserAttribute();
            if (source == null || source.isBlank() || target == null || target.isBlank()) continue;
            var matchingRule = rules.stream().filter(mapping -> mapping.target().equals(target)).findFirst();
            MappingRule rule = explicitProfile ? matchingRule.orElseThrow() : matchingRule.orElse(null);
            var model = new IdentityProviderMapperModel();
            String name = rule == null ? mapper.getName() : rule.id();
            model.setName(name == null || name.isBlank() ? target : name);
            model.setIdentityProviderAlias(alias);
            Map<String, String> config = new HashMap<>();
            SourceKind kind = sourceKind(mapper, rule, protocol);
            if (saml && "username".equalsIgnoreCase(target)) {
                if (source.length() > 256 || source.chars().anyMatch(c -> "${}|\r\n".indexOf(c) >= 0)) {
                    throw new IdentityProviderSetupException("bad_request", "Invalid username source attribute", Status.BAD_REQUEST);
                }
                // The template performs one attribute lookup and always targets the local username.
                model.setIdentityProviderMapper(UsernameTemplateMapper.PROVIDER_ID);
                config.put(UsernameTemplateMapper.TEMPLATE, "${ATTRIBUTE." + source + "}");
                config.put(UsernameTemplateMapper.TARGET, "LOCAL");
            } else {
                model.setIdentityProviderMapper(saml ? UserAttributeMapper.PROVIDER_ID
                        : org.keycloak.broker.oidc.mappers.UserAttributeMapper.PROVIDER_ID);
                config.putAll(sourceConfig(protocol, kind, source));
                config.put(saml ? UserAttributeMapper.USER_ATTRIBUTE
                        : org.keycloak.broker.oidc.mappers.UserAttributeMapper.USER_ATTRIBUTE, target);
            }
            config.put(IdentityProviderMapperModel.SYNC_MODE, IdentityProviderMapperSyncMode.INHERIT.name());
            model.setConfig(config);
            session.identityProviders().createMapper(model);
        }
    }

    private static SourceKind sourceKind(SetupMapper selection, MappingRule rule, String protocol) {
        if (selection.getSourceKind() != null || rule == null) return selection.getSourceKind();
        return rule.defaultSourceByProtocol().get(SetupPolicy.Protocol.valueOf(protocol)).kind();
    }

    private static Map<String, String> sourceConfig(String protocol, SourceKind kind, String source) {
        if (OIDCIdentityProviderFactory.PROVIDER_ID.equals(protocol)) {
            return Map.of(AbstractClaimMapper.CLAIM, MappingSourceNames.nativeOidcClaim(source));
        }
        String key = kind == SourceKind.SAML_ATTRIBUTE_FRIENDLY_NAME
                ? UserAttributeMapper.ATTRIBUTE_FRIENDLY_NAME : UserAttributeMapper.ATTRIBUTE_NAME;
        return Map.of(key, source);
    }
}
