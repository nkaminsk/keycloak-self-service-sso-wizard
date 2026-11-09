package us.illimite.keycloak.scim.provisioning;

import java.security.MessageDigest;
import java.security.SecureRandom;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.util.*;

/** High entropy static bearer compatibility. Opaque secrets are returned only by issue/rotate. */
public final class ProvisioningCredentialService {
    public record RevealedCredential(String id,String secret,long expiresAt) {
        @Override public String toString() {return "RevealedCredential[redacted]";}
    }
    private final ProvisioningStore store;
    private final ProvisioningService lifecycle;
    private final Clock clock;
    private final ProvisioningPolicy policy;
    private final SecureRandom random=new SecureRandom();
    public ProvisioningCredentialService(ProvisioningStore store,ProvisioningNativeAccess nativeAccess,Clock clock) {
        this(store,nativeAccess,clock,ProvisioningPolicy.defaults());
    }
    public ProvisioningCredentialService(ProvisioningStore store,ProvisioningNativeAccess nativeAccess,Clock clock,ProvisioningPolicy policy) {
        this.store=store;this.lifecycle=new ProvisioningService(store,nativeAccess);this.clock=clock;this.policy=Objects.requireNonNull(policy);
    }
    /** Caller must pass current owner/session management authorization before invoking management methods. */
    public RevealedCredential issue(ProvisioningScope scope,long expiresAt) {return issue(scope,expiresAt,null);}
    private RevealedCredential issue(ProvisioningScope scope,long expiresAt,ProvisioningCredentialEntity predecessor) {
        lifecycle.connection(scope,false);
        long now=clock.instant().getEpochSecond();
        if(expiresAt<=now||expiresAt-now>366L*24*60*60)throw new ProvisioningException("invalid_expiry");
        var rows=store.credentials(scope,policy.totalCredentialLimit()+1);
        if(rows.size()>=policy.totalCredentialLimit())throw new ProvisioningException("provisioning_total_credential_limit");
        long active=rows.stream().filter(c->!c.revoked&&c.expiresAt>now&&(predecessor==null||!c.id.equals(predecessor.id))).count();
        if(active>=policy.activeCredentialLimit())throw new ProvisioningException("provisioning_active_credential_limit");
        String id=UUID.randomUUID().toString();byte[] bytes=new byte[32];random.nextBytes(bytes);
        String secret="p1."+id+"."+Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
        var row=new ProvisioningCredentialEntity();row.id=id;row.realmId=scope.realmId();row.connectionId=scope.connectionId();
        row.secretHash=ProvisioningService.hash(secret);row.expiresAt=expiresAt;
        store.insert(row);store.flush();return new RevealedCredential(id,secret,expiresAt);
    }
    public RevealedCredential rotate(ProvisioningScope scope,String oldId,long expiresAt) {
        lifecycle.connection(scope,false);var old=owned(scope,oldId);
        if(old.revoked)throw new ProvisioningException("credential_revoked");
        var reveal=issue(scope,expiresAt,old);old.revoked=true;old.revokedAt=clock.instant().getEpochSecond();store.flush();return reveal;
    }
    public void revoke(ProvisioningScope scope,String id) {
        // Revocation remains available after connection disable.
        var connection=store.lockConnection(scope);
        if(connection==null)throw new ProvisioningException("not_found");
        ProvisioningService.requireConnection(scope,connection);
        var row=owned(scope,id);if(!row.revoked){row.revoked=true;row.revokedAt=clock.instant().getEpochSecond();}store.flush();
    }
    public ProvisioningScope authenticate(String realmId,String bearer) {
        if(bearer==null||bearer.length()!=83||!bearer.startsWith("p1.")||bearer.charAt(39)!='.')throw new ProvisioningException("unauthorized");
        String id=bearer.substring(3,39);
        try {UUID.fromString(id);} catch(IllegalArgumentException invalid) {throw new ProvisioningException("unauthorized");}
        var row=store.credential(id);
        if(row==null||!Objects.equals(realmId,row.realmId))throw new ProvisioningException("unauthorized");
        // The credential names only its connection; the connection row carries the organization (or none).
        var scope=store.connectionScope(row.realmId,row.connectionId);
        if(scope==null)throw new ProvisioningException("unauthorized");
        lifecycle.connection(scope,false); // Also locks against revocation/disable before checking current row state.
        row=store.lockedCredential(scope,id);
        if(row==null||row.revoked||row.expiresAt<=clock.instant().getEpochSecond()
            ||!MessageDigest.isEqual(row.secretHash.getBytes(StandardCharsets.US_ASCII),ProvisioningService.hash(bearer).getBytes(StandardCharsets.US_ASCII)))throw new ProvisioningException("unauthorized");
        return scope;
    }
    private ProvisioningCredentialEntity owned(ProvisioningScope scope,String id) {
        var row=store.lockedCredential(scope,id);if(row==null)throw new ProvisioningException("not_found");
        ProvisioningService.requireOwned(scope,row.realmId,row.connectionId);return row;
    }
}
