package us.illimite.keycloak.scim.models;

import java.util.Arrays;

import us.illimite.keycloak.scim.errors.ProvisioningException;

public record ProvisioningUserProfile(String username, String email, String firstName, String lastName) {
    public ProvisioningUserProfile {
        if(username==null||username.isBlank()||username.length()>255)throw new ProvisioningException("invalid_profile");
        for(String value:Arrays.asList(email, firstName, lastName))if(value!=null&&value.length()>255)throw new ProvisioningException("invalid_profile");
    }
}
