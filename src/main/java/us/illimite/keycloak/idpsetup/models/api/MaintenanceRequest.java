package us.illimite.keycloak.idpsetup.models.api;

import com.fasterxml.jackson.annotation.JsonAnySetter;
import java.util.*;

import us.illimite.keycloak.idpsetup.errors.ProtocolValidationException;
import us.illimite.keycloak.idpsetup.models.api.IdentityProviderSetupDraftRequest.SetupMapper;

/** Closed maintenance input; absent fields preserve the live value. */
public final class MaintenanceRequest {
    private String displayName, clientSecret, certificateOperation;
    private Endpoints endpoints;
    private Set<String> keepEndpoints;
    private List<SetupMapper> mappers;
    private List<String> signingCertificates;
    private final Set<String> unknown = new HashSet<>();
    public MaintenanceRequest() { }

    public MaintenanceRequest(MaintenanceRequest original) {
        this.displayName = original.displayName;
        this.clientSecret = original.clientSecret;
        this.certificateOperation = original.certificateOperation;
        this.endpoints = original.endpoints;
        this.keepEndpoints = original.keepEndpoints;
        this.mappers = original.mappers == null ? null : new java.util.ArrayList<>(original.mappers);
        this.signingCertificates = original.signingCertificates == null ? null : new java.util.ArrayList<>(original.signingCertificates);
        this.unknown.addAll(original.unknown);
    }

    @JsonAnySetter public void captureUnknown(String name,Object value) { unknown.add(name); }
    public void validate() {
        if (!unknown.isEmpty()) throw ProtocolValidationException.unknownFields(unknown);
        if (endpoints != null) endpoints.validate();
        if (mappers != null) for (var mapper : mappers) {
            if (mapper == null) throw ProtocolValidationException.invalid("mappers");
            mapper.validateNoUnknownFields();
        }
    }
    public String getDisplayName(){return displayName;} public void setDisplayName(String v){displayName=v;}
    public String getClientSecret(){return clientSecret;} public void setClientSecret(String v){clientSecret=v;}
    public String getCertificateOperation(){return certificateOperation;} public void setCertificateOperation(String v){certificateOperation=v;}
    public List<String> getSigningCertificates(){return signingCertificates;} public void setSigningCertificates(List<String> v){signingCertificates=v;}
    public Endpoints getEndpoints(){return endpoints;} public void setEndpoints(Endpoints v){endpoints=v;}
    public Set<String> getKeepEndpoints() { return keepEndpoints; }
    public void setKeepEndpoints(Set<String> value) { keepEndpoints = value; }
    public List<SetupMapper> getMappers(){return mappers;} public void setMappers(List<SetupMapper> v){mappers=v;}
    public static final class Endpoints {
        private String authorizationUrl, tokenUrl, userInfoUrl, jwksUrl, logoutUrl, singleSignOnServiceUrl, singleLogoutServiceUrl;
        private final Set<String> unknown = new HashSet<>();
        @JsonAnySetter public void captureUnknown(String name,Object value){unknown.add(name);}
        public void validate(){if(!unknown.isEmpty())throw ProtocolValidationException.unknownFields(unknown);}
        public static Endpoints from(Map<String,String> values) {
            var endpoints = new Endpoints();
            endpoints.authorizationUrl = values.get("authorizationUrl");
            endpoints.tokenUrl = values.get("tokenUrl");
            endpoints.userInfoUrl = values.get("userInfoUrl");
            endpoints.jwksUrl = values.get("jwksUrl");
            endpoints.logoutUrl = values.get("logoutUrl");
            endpoints.singleSignOnServiceUrl = values.get("singleSignOnServiceUrl");
            endpoints.singleLogoutServiceUrl = values.get("singleLogoutServiceUrl");
            return endpoints;
        }
        public Map<String,String> values(){
            Map<String,String> map=new LinkedHashMap<>();
            if(authorizationUrl!=null)map.put("authorizationUrl",authorizationUrl);
            if(tokenUrl!=null)map.put("tokenUrl",tokenUrl);
            if(userInfoUrl!=null)map.put("userInfoUrl",userInfoUrl);
            if(jwksUrl!=null)map.put("jwksUrl",jwksUrl);
            if(logoutUrl!=null)map.put("logoutUrl",logoutUrl);
            if(singleSignOnServiceUrl!=null)map.put("singleSignOnServiceUrl",singleSignOnServiceUrl);
            if(singleLogoutServiceUrl!=null)map.put("singleLogoutServiceUrl",singleLogoutServiceUrl);
            return map;
        }
        public String getAuthorizationUrl(){return authorizationUrl;} public void setAuthorizationUrl(String v){authorizationUrl=v;}
        public String getTokenUrl(){return tokenUrl;} public void setTokenUrl(String v){tokenUrl=v;}
        public String getUserInfoUrl(){return userInfoUrl;} public void setUserInfoUrl(String v){userInfoUrl=v;}
        public String getJwksUrl(){return jwksUrl;} public void setJwksUrl(String v){jwksUrl=v;}
        public String getLogoutUrl(){return logoutUrl;} public void setLogoutUrl(String v){logoutUrl=v;}
        public String getSingleSignOnServiceUrl(){return singleSignOnServiceUrl;} public void setSingleSignOnServiceUrl(String v){singleSignOnServiceUrl=v;}
        public String getSingleLogoutServiceUrl(){return singleLogoutServiceUrl;} public void setSingleLogoutServiceUrl(String v){singleLogoutServiceUrl=v;}
    }
}
