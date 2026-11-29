package us.illimite.keycloak.idpsetup.security;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.*;
import java.util.stream.Stream;
import org.keycloak.models.*;

import us.illimite.keycloak.idpsetup.services.probes.ProbeConfigurationFingerprint;

/** Exact full target state, including native mapper identities and organization routing. Never returned to recipients. */
public final class TargetFingerprint {
    private TargetFingerprint() {}
    public static String compute(IdentityProviderModel provider,Stream<IdentityProviderMapperModel> mappers,List<String> routing) {
        var list=mappers.toList();
        var parts=new ArrayList<String>();
        parts.add(ProbeConfigurationFingerprint.compute(provider,list.stream()));
        parts.add(String.valueOf(provider.isAuthenticateByDefault()));
        parts.add(String.valueOf(provider.isAddReadTokenRoleOnCreate()));
        provider.getOrganizationIds().stream().sorted().forEach(id -> parts.add("org:"+id));
        list.stream().map(m -> String.valueOf(m.getId())).sorted().forEach(id -> parts.add("mapper:"+id));
        routing.stream().sorted().forEach(parts::add);
        try {
            var hash=MessageDigest.getInstance("SHA-256");
            for(String part:parts){byte[] bytes=part.getBytes(StandardCharsets.UTF_8);hash.update(java.nio.ByteBuffer.allocate(4).putInt(bytes.length).array());hash.update(bytes);}
            // Retire capabilities issued before native/delegated update authority was checked at issuance.
            return "v2:" + HexFormat.of().formatHex(hash.digest());
        }catch(Exception e){throw new IllegalStateException(e);}
    }
}
