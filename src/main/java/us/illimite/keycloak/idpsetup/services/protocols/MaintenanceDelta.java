package us.illimite.keycloak.idpsetup.services.protocols;

import java.time.Instant;
import java.net.URI;
import java.util.*;
import org.keycloak.broker.saml.SAMLIdentityProviderConfig;
import org.keycloak.models.*;

import us.illimite.keycloak.idpsetup.errors.ProtocolValidationException;
import us.illimite.keycloak.idpsetup.models.api.IdentityProviderSetupDraftRequest;
import us.illimite.keycloak.idpsetup.models.api.MaintenanceRequest;
import us.illimite.keycloak.idpsetup.models.profiles.MappingSourceNames;
import us.illimite.keycloak.idpsetup.models.profiles.SetupPolicy;
import us.illimite.keycloak.idpsetup.models.profiles.SetupPolicy.MaintenanceCapability;
import us.illimite.keycloak.idpsetup.security.network.OutboundNetworkPolicy;

/** Applies only authorized fields from an owned, tested draft; never copies the clone wholesale. */
public record MaintenanceDelta(Map<String,String> probeReplacements, Plan plan) {
    public static final Set<String> OIDC_ENDPOINTS=Set.of("authorizationUrl","tokenUrl","userInfoUrl","jwksUrl","logoutUrl");
    public static final Set<String> SAML_ENDPOINTS=Set.of("singleSignOnServiceUrl","singleLogoutServiceUrl");
    public static Set<String> editableEndpoints(IdentityProviderModel provider) {
        if ("oidc".equals(provider.getProviderId())) return OIDC_ENDPOINTS;
        return SamlConfigurationPolicy.backchannelLogoutOwnerManaged(provider) ? Set.of("singleSignOnServiceUrl") : SAML_ENDPOINTS;
    }
    /** Only operation selectors are persisted: no secret or certificate values. */
    public record Plan(boolean displayName, Set<String> endpoints, Set<String> mapperNames,
            boolean clientSecret, String certificateOperation) {
        public Plan { endpoints=Set.copyOf(endpoints); mapperNames=Set.copyOf(mapperNames); }
    }
    public static MaintenanceDelta prepare(IdentityProviderModel target,MaintenanceRequest request,SetupPolicy policy) {
        return prepare(target,request,policy,new OutboundNetworkPolicy());
    }
    /** Only endpoints selected in the preceding revision can be retained without resubmitting their value. */
    public static MaintenanceDelta correct(IdentityProviderModel target, MaintenanceRequest request, SetupPolicy policy,
            IdentityProviderModel draft, Plan prior) {
        var keep = request.getKeepEndpoints();
        if (keep == null) return prepare(target, request, policy);
        request.validate();
        if (keep.isEmpty() || keep.stream().anyMatch(Objects::isNull) || !prior.endpoints().containsAll(keep)
                || !editableEndpoints(target).containsAll(keep)) throw invalid();
        var values = request.getEndpoints() == null ? new HashMap<String,String>() : request.getEndpoints().values();
        for (String key : keep) {
            String saved = draft.getConfig().get(key);
            if (saved == null || values.putIfAbsent(key, saved) != null) throw invalid();
        }
        var resolved = new MaintenanceRequest(request);
        resolved.setEndpoints(MaintenanceRequest.Endpoints.from(values));
        resolved.setKeepEndpoints(null);
        return prepare(target, resolved, policy);
    }
    static MaintenanceDelta prepare(IdentityProviderModel target,MaintenanceRequest request,SetupPolicy policy,OutboundNetworkPolicy network) {
        if(request==null)throw invalid(); request.validate();
        if (request.getKeepEndpoints() != null) throw invalid();
        if("oidc".equals(target.getProviderId())) OidcConfigurationPolicy.authMethod(target.getConfig().get("clientAuthMethod"));
        Map<String,String> values=new HashMap<>(); Set<String> endpoints=new HashSet<>(), names=new HashSet<>();
        if(request.getDisplayName()!=null){
            require(policy,MaintenanceCapability.DISPLAY_NAME);
            IdentityProviderSetupDraftRequest.requireDisplayName(request.getDisplayName());
        }
        if(request.getEndpoints()!=null){
            require(policy,MaintenanceCapability.ENDPOINTS);
            var supplied=request.getEndpoints().values();
            var allowed="oidc".equals(target.getProviderId())?OIDC_ENDPOINTS:SAML_ENDPOINTS;
            if(supplied.isEmpty()||!allowed.containsAll(supplied.keySet()))throw invalid();
            supplied.forEach((key,value)->requireEndpointChangeAllowed(target,key,value));
            supplied.forEach((key,value)->values.put(key,validatedEndpoint(target,key,value,network)));
            endpoints.addAll(supplied.keySet());
            // Preserve the owner's semantic token-endpoint audience when its endpoint changes.
            if(supplied.containsKey("tokenUrl")&&Objects.equals(target.getConfig().get("clientAssertionAudience"),target.getConfig().get("tokenUrl")))
                values.put("clientAssertionAudience",values.get("tokenUrl"));
        }
        if(request.getClientSecret()!=null){
            require(policy,MaintenanceCapability.CREDENTIAL_ROTATION);
            if(!"oidc".equals(target.getProviderId()))throw invalid();
            values.putAll(CredentialDelta.oidcClientSecret(request.getClientSecret()).replacements());
        }
        if(request.getCertificateOperation()!=null||request.getSigningCertificates()!=null){
            if(!"saml".equals(target.getProviderId())||request.getCertificateOperation()==null)throw invalid();
            MaintenanceCapability capability;
            try { capability=MaintenanceCapability.valueOf("CERTIFICATE_"+request.getCertificateOperation()); }
            catch(IllegalArgumentException e){throw invalid();}
            require(policy,capability);
            SamlConfigurationPolicy.requireStaticCertificateVerification(target);
            var certificates=CertificateSetPolicy.plan(request.getCertificateOperation(),request.getSigningCertificates(),target.getConfig().get("signingCertificate"),Instant.now());
            values.put("signingCertificate",certificates.probe());
            if(target.getConfig().containsKey("validatingX509Certs"))values.put("validatingX509Certs",certificates.probe());
        }
        if(request.getMappers()!=null){
            require(policy,MaintenanceCapability.PROFILE_MAPPINGS);
            if(request.getMappers().isEmpty()||request.getMappers().size()>32)throw invalid();
            for(var mapper:request.getMappers()){
                var rule=ruleFor(policy,mapper.getUserAttribute());
                if("username".equalsIgnoreCase(rule.target())||!names.add(rule.id()))throw invalid();
                var expected=rule.defaultSourceByProtocol().get(SetupPolicy.Protocol.valueOf(target.getProviderId()));
                String source=mapper.getAttributeName();
                if(expected==null||!MappingSourceNames.valid(SetupPolicy.Protocol.valueOf(target.getProviderId()),source)
                        ||mapper.getSourceKind()!=null&&mapper.getSourceKind()!=expected.kind()
                        ||!rule.sourceEditable()&&!expected.name().equals(source))throw invalid();
            }
        }
        if(values.isEmpty()&&request.getDisplayName()==null&&names.isEmpty())throw invalid();
        return new MaintenanceDelta(Map.copyOf(values),new Plan(request.getDisplayName()!=null,endpoints,names,
                request.getClientSecret()!=null,request.getCertificateOperation()));
    }
    public static Map<String,String> activation(IdentityProviderModel target,IdentityProviderModel draft,Plan plan,SetupPolicy policy){
        if("oidc".equals(target.getProviderId())) {
            OidcConfigurationPolicy.authMethod(target.getConfig().get("clientAuthMethod"));
            OidcConfigurationPolicy.authMethod(draft.getConfig().get("clientAuthMethod"));
        }
        requireDraftSettings(target, draft, plan);
        Map<String,String> result=new HashMap<>(target.getConfig());
        if(plan.displayName())require(policy,MaintenanceCapability.DISPLAY_NAME);
        if(!plan.mapperNames().isEmpty())require(policy,MaintenanceCapability.PROFILE_MAPPINGS);
        if(!plan.endpoints().isEmpty()){
            require(policy,MaintenanceCapability.ENDPOINTS);
            Set<String> allowed="oidc".equals(target.getProviderId())?OIDC_ENDPOINTS:SAML_ENDPOINTS;
            if(!allowed.containsAll(plan.endpoints()))throw invalid();
            var network = new OutboundNetworkPolicy();
            for(String key:plan.endpoints())result.put(key,validatedEndpoint(target,key,draft.getConfig().get(key),network));
            if(plan.endpoints().contains("tokenUrl")&&Objects.equals(target.getConfig().get("clientAssertionAudience"),target.getConfig().get("tokenUrl")))result.put("clientAssertionAudience",result.get("tokenUrl"));
        }
        if(plan.clientSecret()){
            require(policy,MaintenanceCapability.CREDENTIAL_ROTATION);
            if(!"oidc".equals(target.getProviderId()))throw invalid();
            result.putAll(CredentialDelta.oidcClientSecret(draft.getConfig().get("clientSecret")).replacements());
        }
        if(plan.certificateOperation()!=null){
            require(policy,MaintenanceCapability.valueOf("CERTIFICATE_"+plan.certificateOperation()));
            var set=CertificateSetPolicy.plan(plan.certificateOperation(),Arrays.asList(draft.getConfig().get("signingCertificate").split(",",-1)),target.getConfig().get("signingCertificate"),Instant.now());
            result.put("signingCertificate",set.activation());
            if(result.containsKey("validatingX509Certs"))result.put("validatingX509Certs",set.activation());
        }
        return result;
    }
    /** Recheck saved plans against the live recipient and the trust settings actually used by the probe. */
    public static void requireDraftSettings(IdentityProviderModel target, IdentityProviderModel draft, Plan plan) {
        if (plan.certificateOperation() != null) {
            SamlConfigurationPolicy.requireStaticCertificateVerification(target);
            SamlConfigurationPolicy.requireStaticCertificateVerification(draft);
        }
        for (String key : plan.endpoints()) requireEndpointChangeAllowed(target, key, draft.getConfig().get(key));
    }
    private static String validatedEndpoint(IdentityProviderModel target, String key, String value, OutboundNetworkPolicy network) {
        String normalized = network.validateHttpsEndpoint(value).uri().toASCIIString();
        // Preserve an owner-configured backchannel destination verbatim, including its path and query.
        return backchannelLogout(target, key) ? value : normalized;
    }
    private static boolean backchannelLogout(IdentityProviderModel target, String key) {
        return SAMLIdentityProviderConfig.SINGLE_LOGOUT_SERVICE_URL.equals(key)
                && SamlConfigurationPolicy.backchannelLogoutOwnerManaged(target);
    }
    private static void requireEndpointChangeAllowed(IdentityProviderModel target, String key, String replacement) {
        if (backchannelLogout(target, key) && !Objects.equals(target.getConfig().get(key), replacement))
            throw ProtocolValidationException.code("backchannel_logout_url_owner_managed",
                    "Ask a realm owner to change the SAML backchannel logout URL in Keycloak.");
        if(!"oidc".equals(target.getProviderId()))return;
        if(!OIDC_ENDPOINTS.contains(key)||!endpointOrigin(target.getConfig()==null?null:target.getConfig().get(key)).equals(endpointOrigin(replacement)))
            throw recipientChanged();
    }
    private record EndpointOrigin(String scheme,String host,int port) {}
    private static EndpointOrigin endpointOrigin(String value) {
        try {
            if(value==null||value.isBlank())throw recipientChanged();
            URI uri=URI.create(value);
            String scheme=uri.getScheme()==null?"":uri.getScheme().toLowerCase(Locale.ROOT);
            if(!Set.of("https","http").contains(scheme)||uri.getHost()==null||uri.getRawUserInfo()!=null
                    ||uri.getRawFragment()!=null||uri.getPort()==0||uri.getPort()>65535)throw recipientChanged();
            return new EndpointOrigin(scheme,uri.getHost().toLowerCase(Locale.ROOT),
                    uri.getPort()<0?("https".equals(scheme)?443:80):uri.getPort());
        } catch(IllegalArgumentException malformed) {throw recipientChanged();}
    }
    private static ProtocolValidationException recipientChanged() {
        return ProtocolValidationException.code("maintenance_endpoint_origin_changed",
                "Keep this endpoint's current scheme, host and port. Ask a realm owner to configure a different server in Keycloak.");
    }
    /** Only a matching owner profile mapper may be replaced; unrelated native mappers are preserved. */
    public static boolean managedMapper(IdentityProviderMapperModel mapper,SetupPolicy policy,String protocol,Set<String> names){
        if(!names.contains(mapper.getName()))return false;
        var rule=policy.mappings().stream().filter(r->r.id().equals(mapper.getName())).findFirst().orElseThrow(MaintenanceDelta::invalid);
        String type="oidc".equals(protocol)?org.keycloak.broker.oidc.mappers.UserAttributeMapper.PROVIDER_ID:org.keycloak.broker.saml.mappers.UserAttributeMapper.PROVIDER_ID;
        if("username".equalsIgnoreCase(rule.target())||!type.equals(mapper.getIdentityProviderMapper())
                ||!rule.target().equals(mapper.getConfig().get("user.attribute")))throw invalid();
        return true;
    }
    /** Profile authority is checked against exact names and native target semantics before claim evaluation. */
    public static List<IdentityProviderMapperModel> profileMappers(SetupPolicy policy,String protocol,List<IdentityProviderMapperModel> all) {
        var rules=policy.mappings().stream().collect(java.util.stream.Collectors.toMap(SetupPolicy.MappingRule::id,r->r));
        var targets=all.stream().map(m -> rules.get(m.getName())).filter(Objects::nonNull)
                .map(SetupPolicy.MappingRule::target).collect(java.util.stream.Collectors.toSet());
        Set<String> seen=new HashSet<>(); List<IdentityProviderMapperModel> selected=new ArrayList<>();
        for(var mapper:all){
            var rule=rules.get(mapper.getName());
            if(rule==null){
                if(targets.contains(mapper.getConfig().get("user.attribute")))throw invalid();
                continue;
            }
            if(!seen.add(rule.id()))throw invalid();
            if("username".equals(rule.target())) {
                boolean saml="saml".equals(protocol)&&org.keycloak.broker.saml.mappers.UsernameTemplateMapper.PROVIDER_ID.equals(mapper.getIdentityProviderMapper())
                        &&"LOCAL".equals(mapper.getConfig().get("target"));
                boolean oidc="oidc".equals(protocol)&&org.keycloak.broker.oidc.mappers.UserAttributeMapper.PROVIDER_ID.equals(mapper.getIdentityProviderMapper())
                        &&"username".equals(mapper.getConfig().get("user.attribute"));
                if(!saml&&!oidc)throw invalid();
            } else managedMapper(mapper,policy,protocol,Set.of(rule.id()));
            selected.add(mapper);
        }
        return List.copyOf(selected);
    }

    /** Merge only the authorized source; synchronization and all owner-selected native options survive. */
    public static Map<String,String> mapperSourceConfig(String protocol,Map<String,String> original,Map<String,String> selected) {
        var merged=new HashMap<>(original);
        if("oidc".equals(protocol)) {
            String claim=selected.get("claim");if(claim==null||claim.isBlank())throw invalid();
            merged.put("claim",claim);
        } else if("saml".equals(protocol)) {
            String name=selected.get("attribute.name"), friendly=selected.get("attribute.friendly.name");
            if((name==null)==(friendly==null)||(name!=null?name:friendly).isBlank())throw invalid();
            merged.remove("attribute.name");merged.remove("attribute.friendly.name");
            merged.put(name!=null?"attribute.name":"attribute.friendly.name",name!=null?name:friendly);
        } else throw invalid();
        return merged;
    }
    public static SetupPolicy.MappingRule ruleFor(SetupPolicy policy,String target){return policy.mappings().stream().filter(r->r.target().equals(target)).findFirst().orElseThrow(MaintenanceDelta::invalid);}
    private static void require(SetupPolicy policy,MaintenanceCapability cap){if(!policy.requireTwoSuccessfulTests()||!policy.maintenanceCapabilities().contains(cap))throw invalid();}
    private static ProtocolValidationException invalid(){return ProtocolValidationException.invalid("maintenance");}
}
