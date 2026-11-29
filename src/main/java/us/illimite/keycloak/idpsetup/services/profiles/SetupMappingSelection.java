package us.illimite.keycloak.idpsetup.services.profiles;

import java.util.*;
import org.keycloak.models.IdentityProviderMapperModel;

import us.illimite.keycloak.idpsetup.models.api.IdentityProviderSetupDraftRequest.SetupMapper;
import us.illimite.keycloak.idpsetup.models.profiles.MappingSourceNames;
import us.illimite.keycloak.idpsetup.models.profiles.MappingTargetPolicy;
import us.illimite.keycloak.idpsetup.models.profiles.SetupPolicy;

/** Applies the frozen owner mapping authority to recipient selections. */
public final class SetupMappingSelection {
    private SetupMappingSelection() {}

    public record Selection(String id, String label, String target, boolean required, SetupPolicy.MappingSource source) {}

    public static List<Selection> validate(SetupPolicy policy, SetupPolicy.Protocol protocol,
            List<SetupMapper> submitted, Set<String> nativeAttributes, boolean explicitProfile) {
        Objects.requireNonNull(policy);
        if (!policy.allowedProtocols().contains(protocol)) throw SetupPolicy.invalid();
        List<SetupMapper> mappings = submitted == null ? List.of() : submitted;
        if (mappings.size() > 32) throw SetupPolicy.invalid();
        Map<String, SetupMapper> byTarget = new HashMap<>();
        for (SetupMapper mapper : mappings) {
            if (mapper == null || mapper.getUserAttribute() == null
                    || byTarget.putIfAbsent(mapper.getUserAttribute(), mapper) != null) throw SetupPolicy.invalid();
        }
        policy.validateTargets(nativeAttributes, explicitProfile);
        List<Selection> selected = new ArrayList<>();
        for (SetupPolicy.MappingRule rule : explicitProfile ? policy.allMappings() : policy.additionalMappings()) {
            SetupMapper mapper = byTarget.remove(rule.target());
            if (mapper == null) {
                if (rule.required()) throw SetupPolicy.invalid();
                continue;
            }
            var expected = rule.defaultSourceByProtocol().get(protocol);
            if (expected == null) throw SetupPolicy.invalid();
            var kind = mapper.getSourceKind() == null ? expected.kind() : mapper.getSourceKind();
            String name = mapper.getAttributeName();
            if (kind != expected.kind() || !MappingSourceNames.valid(protocol, name) || (!rule.sourceEditable() && !expected.name().equals(name)))
                throw SetupPolicy.invalid();
            selected.add(new Selection(rule.id(), rule.label(), rule.target(), rule.required(),
                    new SetupPolicy.MappingSource(kind, name)));
        }
        if (explicitProfile && !byTarget.isEmpty()) throw SetupPolicy.invalid();
        for (SetupMapper mapper : byTarget.values()) {
            if (!MappingSourceNames.valid(protocol, mapper.getAttributeName())) throw SetupPolicy.invalid();
            MappingTargetPolicy.validate(mapper.getUserAttribute(), nativeAttributes, false);
        }
        return List.copyOf(selected);
    }

    /** Rebuild selections from the exact native mappers used by the draft during the broker probe. */
    public static List<Selection> fromNative(SetupPolicy policy, SetupPolicy.Protocol protocol,
            List<IdentityProviderMapperModel> nativeMappers, Set<String> nativeAttributes) {
        return fromNative(policy, protocol, nativeMappers, nativeAttributes, true);
    }

    public static List<Selection> fromNative(SetupPolicy policy, SetupPolicy.Protocol protocol,
            List<IdentityProviderMapperModel> nativeMappers, Set<String> nativeAttributes, boolean explicitProfile) {
        return validate(policy, protocol, readNativeMappers(protocol, nativeMappers, true), nativeAttributes, explicitProfile);
    }

    /** Validated, typed selections for safe editing of an existing hidden draft. */
    public static List<SetupMapper> readDraftMappers(SetupPolicy policy, SetupPolicy.Protocol protocol,
            List<IdentityProviderMapperModel> nativeMappers, Set<String> nativeAttributes, boolean explicitProfile) {
        List<SetupMapper> mappers = readNativeMappers(protocol, nativeMappers, false);
        validate(policy, protocol, mappers, nativeAttributes, explicitProfile);
        return List.copyOf(mappers);
    }

    private static List<SetupMapper> readNativeMappers(SetupPolicy.Protocol protocol,
            List<IdentityProviderMapperModel> nativeMappers, boolean verifyClaimPath) {
        List<SetupMapper> submitted = new ArrayList<>();
        for (IdentityProviderMapperModel nativeMapper : nativeMappers) {
            if (nativeMapper == null || nativeMapper.getConfig() == null) throw SetupPolicy.invalid();
            var config = nativeMapper.getConfig();
            SetupMapper mapper = new SetupMapper();
            mapper.setName(nativeMapper.getName());
            if (protocol == SetupPolicy.Protocol.oidc) {
                if (!org.keycloak.broker.oidc.mappers.UserAttributeMapper.PROVIDER_ID
                        .equals(nativeMapper.getIdentityProviderMapper())) throw SetupPolicy.invalid();
                String path = config.get(org.keycloak.broker.oidc.mappers.AbstractClaimMapper.CLAIM);
                String source = MappingSourceNames.editableOidcClaim(path);
                // Older drafts may store a URI without escapes. Allow editing, and require correction
                // before a probe or activation can attest to the literal claim promised by the form.
                if (verifyClaimPath && source != null && !path.equals(MappingSourceNames.nativeOidcClaim(source)))
                    throw SetupPolicy.invalid();
                mapper.setAttributeName(source);
                mapper.setUserAttribute(config.get(org.keycloak.broker.oidc.mappers.UserAttributeMapper.USER_ATTRIBUTE));
                mapper.setSourceKind(SetupPolicy.SourceKind.OIDC_CLAIM);
            } else if (org.keycloak.broker.saml.mappers.UsernameTemplateMapper.PROVIDER_ID
                    .equals(nativeMapper.getIdentityProviderMapper())) {
                String template = config.get(org.keycloak.broker.saml.mappers.UsernameTemplateMapper.TEMPLATE);
                if (template == null || !template.startsWith("${ATTRIBUTE.") || !template.endsWith("}")
                        || !"LOCAL".equals(config.get(org.keycloak.broker.saml.mappers.UsernameTemplateMapper.TARGET)))
                    throw SetupPolicy.invalid();
                mapper.setUserAttribute("username");
                mapper.setAttributeName(template.substring(12, template.length() - 1));
                mapper.setSourceKind(SetupPolicy.SourceKind.SAML_ATTRIBUTE_NAME);
            } else {
                if (!org.keycloak.broker.saml.mappers.UserAttributeMapper.PROVIDER_ID
                        .equals(nativeMapper.getIdentityProviderMapper())) throw SetupPolicy.invalid();
                String name = config.get(org.keycloak.broker.saml.mappers.UserAttributeMapper.ATTRIBUTE_NAME);
                String friendly = config.get(org.keycloak.broker.saml.mappers.UserAttributeMapper.ATTRIBUTE_FRIENDLY_NAME);
                if (name != null && !name.isBlank() && friendly != null && !friendly.isBlank()) throw SetupPolicy.invalid();
                mapper.setUserAttribute(config.get(org.keycloak.broker.saml.mappers.UserAttributeMapper.USER_ATTRIBUTE));
                mapper.setAttributeName(friendly != null && !friendly.isBlank() ? friendly : name);
                mapper.setSourceKind(friendly != null && !friendly.isBlank()
                        ? SetupPolicy.SourceKind.SAML_ATTRIBUTE_FRIENDLY_NAME : SetupPolicy.SourceKind.SAML_ATTRIBUTE_NAME);
            }
            submitted.add(mapper);
        }
        return submitted;
    }
}
