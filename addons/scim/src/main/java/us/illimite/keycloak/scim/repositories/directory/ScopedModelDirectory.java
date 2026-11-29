package us.illimite.keycloak.scim.repositories.directory;

import static us.illimite.keycloak.scim.repositories.directory.KeycloakScopedScimBackend.*;

import java.util.*;
import jakarta.persistence.EntityManager;
import org.keycloak.connections.jpa.JpaConnectionProvider;
import org.keycloak.models.*;
import org.keycloak.scim.protocol.ForbiddenException;
import org.keycloak.scim.resource.group.Member;
import org.keycloak.scim.resource.spi.ScimPatchException;
import org.keycloak.scim.resource.user.Email;

import us.illimite.keycloak.scim.errors.ProvisioningException;
import us.illimite.keycloak.scim.models.ProvisioningResource;
import us.illimite.keycloak.scim.models.ProvisioningScope;
import us.illimite.keycloak.scim.repositories.provisioning.ProvisioningNativeAccess;

/** Native provider-backed projection of a bounded batch. Only scalar resource data escapes its session. */
final class ScopedModelDirectory {
    private final KeycloakSession session;
    private final ProvisioningScope scope;
    private final ProvisioningNativeAccess nativeAccess;
    private final EntityManager em;

    ScopedModelDirectory(KeycloakSession session,ProvisioningScope scope,ProvisioningNativeAccess nativeAccess) {
        this.session=session;
        this.scope=scope;
        this.nativeAccess=nativeAccess;
        this.em=session.getProvider(JpaConnectionProvider.class).getEntityManager();
    }
    int collect(String kind,List<DirectoryCandidate> candidates,NativePage page) {
        if(kind.equals("GROUP")){
            return readGroups(candidates,page);
        }
        for(var candidate:candidates) {
            var active=visibleUserActive(candidate);
            if(active==null)continue;
            if(page.wantsNext()) {
                var result=userProjection(candidate.resource(),active);
                if(result==null)continue;
                page.resources.add(result);
            }
            page.total++;
        }
        return candidates.size();
    }
    ScimProjection userProjection(ProvisioningResource resource,boolean active){
        UserModel user=session.users().getUserById(session.getContext().getRealm(),resource.nativeId());
        if(user==null)return null;
        var result=projection(resource);
        result.put("userName",user.getUsername());result.put("name.givenName",user.getFirstName());result.put("name.familyName",user.getLastName());result.put("projection_active",active);
        if(user.getEmail()!=null){Email email=new Email();email.setValue(user.getEmail());email.setPrimary(true);result.put("emails",List.of(email));}
        return result;
    }
    private static ScimProjection projection(ProvisioningResource resource){
        var result=new ScimProjection(resource.id());result.version=resource.version();result.put("projection_externalId",resource.externalId());return result;
    }
    private record GroupRead(ProvisioningResource resource,Set<String> nativeMembers) {}
    /** Split provider-backed memberships into bounded batches. Shared members are checked once per batch. */
    int readGroups(List<DirectoryCandidate> candidates,NativePage page){
        List<GroupRead> groups=new ArrayList<>();Set<String> nativeIds=new HashSet<>();int edges=0, consumed=0;
        for(var candidate:candidates){
            try{
                var resource=candidate.resource();
                // The native membership provider validates group ownership and inherited authority.
                var members=nativeAccess.groupMembers(scope,resource.nativeId());enforceLimit(members.size());
                long newUsers=members.stream().filter(member->!nativeIds.contains(member)).count();
                if(edges+members.size()>MAX_GROUP_EDGES || nativeIds.size()+newUsers>MAX_GROUP_USERS) {
                    break; // Retry this group in a fresh session after validating the current batch.
                }
                edges+=members.size(); nativeIds.addAll(members);
                groups.add(new GroupRead(resource,members));
            }catch(ProvisioningException e){if(!hidden(e))throw translate(e);}
            consumed++;
        }
        validateMembers(groups,nativeIds,page);
        return consumed;
    }
    private void validateMembers(List<GroupRead> groups,Set<String> nativeIds,NativePage page) {
        Map<String,DirectoryCandidate> owned=scopedMembers(nativeIds);
        Map<String,Boolean> validated=new HashMap<>();
        for(var group:groups){
            boolean visible=true;
            for(String nativeId:group.nativeMembers()){
                var user=owned.get(nativeId);if(user==null)throw new ForbiddenException();
                if(!validated.containsKey(nativeId)){
                    var active=visibleUserActive(user);
                    if(Boolean.FALSE.equals(active))throw new ForbiddenException();
                    validated.put(nativeId,active!=null);
                }
                if(!validated.get(nativeId))visible=false;
            }
            if(!visible)continue;
            if(page.wantsNext()) {
                var model=session.groups().getGroupById(session.getContext().getRealm(),group.resource().nativeId());
                if(model==null)continue;
                page.edges+=group.nativeMembers().size();
                if(page.edges>MAX_GROUP_EDGES)throw new ScimPatchException("Request a smaller group page");
                var members=group.nativeMembers().stream().map(id->owned.get(id).resource().id()).sorted().map(id->{
                    var member=new Member();member.setValue(id);member.setType("User");return member;
                }).toList();
                var result=projection(group.resource());result.put("displayName",model.getName());result.put("members",members);
                page.resources.add(result);
            }
            page.total++;
        }
    }
    static final class NativePage {
        final int offset, limit;
        final List<ScimProjection> resources=new ArrayList<>();
        long total;
        int edges;
        NativePage(int offset,int limit){this.offset=offset;this.limit=limit;}
        boolean wantsNext(){return total>=offset && resources.size()<limit;}
    }
    static boolean hidden(ProvisioningException e){return Set.of("not_found","user_not_manageable","membership_drift").contains(e.getMessage());}
    /** Null hides a missing, federated, privileged or drifted user. False is a visible inactive user. */
    private Boolean visibleUserActive(DirectoryCandidate candidate){
        if(candidate.localUserEnabled()==null)return null;
        var binding=candidate.resource();
        try {
            var user=nativeAccess.readLocalUser(scope,binding.nativeId(),candidate.localUserEnabled());
            user.requireReadable(scope,binding.active());
            return binding.active() && user.enabled();
        } catch(ProvisioningException e){if(hidden(e))return null;throw translate(e);}
    }
    private Map<String,DirectoryCandidate> scopedMembers(Set<String> nativeIds){
        if(nativeIds.isEmpty()) return Map.of();
        enforceLimit(nativeIds.size());
        var rows=em.createQuery(DirectoryCandidate.select("USER")+" where p.realmId=:realm and p.connectionId=:connection and p.kind='USER' and p.nativeId in :nativeIds and p.deleted=false",Object[].class)
                .setParameter("realm",scope.realmId()).setParameter("connection",scope.connectionId())
                .setParameter("nativeIds",nativeIds).setMaxResults(MAX_GROUP_MEMBERS+1).getResultList();
        enforceLimit(rows.size());
        Map<String,DirectoryCandidate> owned=new HashMap<>();
        for(var row:rows){var candidate=DirectoryCandidate.from(row);owned.put(candidate.resource().nativeId(),candidate);}
        return owned;
    }
    private static void enforceLimit(int size){if(size>MAX_GROUP_MEMBERS)throw new ScimPatchException("Group exceeds 1000 members");}
}
