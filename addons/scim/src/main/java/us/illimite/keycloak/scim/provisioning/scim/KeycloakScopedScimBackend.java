package us.illimite.keycloak.scim.provisioning.scim;
import java.util.*;
import jakarta.persistence.*;
import org.keycloak.connections.jpa.JpaConnectionProvider;
import org.keycloak.models.*;
import org.keycloak.scim.resource.spi.*;
import org.keycloak.scim.resource.group.Member;
import org.keycloak.scim.resource.user.Email;
import org.keycloak.scim.protocol.ForbiddenException;

import us.illimite.keycloak.scim.provisioning.*;

/** Connection SQL predicate and native filter run before safety validation, count, or pagination. */
public final class KeycloakScopedScimBackend implements ScopedScimBackend {
    static final class DefaultGroupConflict extends ModelDuplicateException {
        DefaultGroupConflict() { super("default_group_policy_conflict"); }
    }
    public static final int MAX_GROUP_MEMBERS=1000;
    public static final int MAX_GROUP_EDGES=10000;
    public static final int MAX_GROUP_USERS=1000;
    private final KeycloakSession session;private final ProvisioningScope scope;private final ProvisioningStore store;
    private final ProvisioningService lifecycle;private final ProvisioningNativeAccess nativeAccess;private final EntityManager em;
    public KeycloakScopedScimBackend(KeycloakSession session,ProvisioningScope scope,ProvisioningStore store,ProvisioningService lifecycle,ProvisioningNativeAccess nativeAccess){this.session=session;this.scope=scope;this.store=store;this.lifecycle=lifecycle;this.nativeAccess=nativeAccess;this.em=session.getProvider(JpaConnectionProvider.class).getEntityManager();}
    @Override public boolean realmWide(){return scope.realmWide();}
    /** The scope verb a SCIM request needs: its HTTP method, except that POST {@code .search} is a read. */
    static String operation(String method,String path){
        if(method==null)return null;
        String verb=method.toUpperCase(java.util.Locale.ROOT);
        return "POST".equals(verb)&&path!=null&&path.endsWith("/.search")?"GET":verb;
    }
    public void authorize(String kind,boolean write){
        var row=store.lockConnection(scope);
        if(row==null||!scope.realmId().equals(row.realmId)||!Objects.equals(scope.organizationId(),row.organizationId)||!scope.connectionId().equals(row.id)||!"ACTIVE".equals(row.state)
            ||("USER".equals(kind)&&!row.usersAllowed())||("GROUP".equals(kind)&&!row.groupsAllowed()))throw new ForbiddenException();
        // The token may perform only the operations its connection's scopes name (a search POST is a read).
        var request=session.getContext().getHttpRequest();
        String operation=request==null?null:operation(request.getHttpMethod(),request.getUri()==null?null:request.getUri().getPath());
        if(operation==null||!row.allows(operation,kind))throw new ForbiddenException();
        try{nativeAccess.requireOrganization(scope);}catch(ProvisioningException denied){throw new ForbiddenException();}
    }
    public ScimProjection get(String kind,String id){
        authorize(kind,false);
        try{
            if(kind.equals("GROUP")){
                var resource=lifecycle.getGroup(scope,id);
                var page=new NativePage(0,1);readGroups(List.of(new DirectoryCandidate(resource,null)),page);
                return page.resources.isEmpty()?null:page.resources.get(0);
            }
            var resource=lifecycle.getUser(scope,id);
            return userProjection(resource,resource.active());
        }catch(ProvisioningException e){if(hidden(e))return null;throw translate(e);}
    }
    private ScimProjection userProjection(ProvisioningService.Resource resource,boolean active){
        UserModel user=session.users().getUserById(session.getContext().getRealm(),resource.nativeId());
        if(user==null)return null;
        var result=projection(resource);
        result.put("userName",user.getUsername());result.put("name.givenName",user.getFirstName());result.put("name.familyName",user.getLastName());result.put("projection_active",active);
        if(user.getEmail()!=null){Email email=new Email();email.setValue(user.getEmail());email.setPrimary(true);result.put("emails",List.of(email));}
        return result;
    }
    private static ScimProjection projection(ProvisioningService.Resource resource){
        var result=new ScimProjection(resource.id());result.version=resource.version();result.put("projection_externalId",resource.externalId());return result;
    }
    private record GroupRead(ProvisioningService.Resource resource,Set<String> nativeMembers) {}
    /** Split provider-backed memberships into bounded batches. Shared members are checked once per batch. */
    private void readGroups(List<DirectoryCandidate> candidates,NativePage page){
        List<GroupRead> groups=new ArrayList<>();Set<String> nativeIds=new HashSet<>();int edges=0;
        for(var candidate:candidates){
            try{
                var resource=candidate.resource();
                // The native membership provider validates group ownership and inherited authority.
                var members=nativeAccess.groupMembers(scope,resource.nativeId());enforceLimit(members.size());
                long newUsers=members.stream().filter(member->!nativeIds.contains(member)).count();
                if(edges+members.size()>MAX_GROUP_EDGES || nativeIds.size()+newUsers>MAX_GROUP_USERS) {
                    validateMembers(groups,nativeIds,page);
                    groups.clear(); nativeIds.clear(); edges=0;
                }
                edges+=members.size(); nativeIds.addAll(members);
                groups.add(new GroupRead(resource,members));
            }catch(ProvisioningException e){if(!hidden(e))throw translate(e);}
        }
        validateMembers(groups,nativeIds,page);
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
    private static final class NativePage {
        final int offset, limit;
        final List<ScimProjection> resources=new ArrayList<>();
        long total;
        int edges;
        NativePage(int offset,int limit){this.offset=offset;this.limit=limit;}
        boolean wantsNext(){return total>=offset && resources.size()<limit;}
    }
    private static boolean hidden(ProvisioningException e){return Set.of("not_found","user_not_manageable","membership_drift").contains(e.getMessage());}
    /** Null hides a missing, federated, privileged or drifted user. False is a visible inactive user. */
    private Boolean visibleUserActive(DirectoryCandidate candidate){
        if(candidate.localUserEnabled()==null)return null;
        var binding=candidate.resource();
        try {
            var user=nativeAccess.readLocalUser(scope,binding.nativeId(),candidate.localUserEnabled());
            ProvisioningService.requireReadableUser(scope,binding.active(),user);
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
    public Page query(String kind,SearchOptions options,ScopedScimProvider<?> provider){
        authorize(kind,false);
        try { lifecycle.requireReadableConnection(scope,kind); }
        catch (ProvisioningException e) { throw translate(e); }
        var directory=new ScopedDirectoryQuery(em,session,scope,kind,options,provider);
        if(directory.supportsNativeTables()) return directory.page();

        // Custom permissions or external storage may supply facts outside the local tables. Seek through
        // filtered IDs once and run the native checks in bounded batches, retaining only the requested page.
        var page=new NativePage(ScopedScimBackend.offset(options),ScopedScimBackend.limit(options));
        String after=null;
        do {
            var candidates=directory.candidates(after,128);
            if(candidates.isEmpty())break;
            if(kind.equals("GROUP"))readGroups(candidates,page);
            else for(var candidate:candidates) {
                var active=visibleUserActive(candidate);
                if(active==null)continue;
                if(page.wantsNext()){
                    var result=userProjection(candidate.resource(),active);
                    if(result==null)continue;
                    page.resources.add(result);
                }
                page.total++;
            }
            after=candidates.size()==128?candidates.get(candidates.size()-1).resource().id():null;
        } while(after!=null);
        return new Page(page.resources,page.total);
    }
    public ScimProjection create(String kind,ScimProjection model){authorize(kind,true);try{
        ProvisioningService.Resource result;
        if(kind.equals("USER"))result=lifecycle.createUser(scope,model.string("projection_externalId"),profile(model),(Boolean)model.values.get("projection_active"));
        else result=lifecycle.createGroup(scope,model.string("projection_externalId"),model.string("displayName"),memberIds(model));
        var created = get(kind,result.id());
        if (created == null) {
            nativeAccess.rollbackOnly();
            throw new ModelDuplicateException("Created resource is outside the connection's management policy");
        }
        return created;
    }catch(ProvisioningException e){throw translate(e);}}
    public ScimProjection update(String kind,ScimProjection model){authorize(kind,true);try{
        var current=get(kind,model.id);if(current==null)throw new ForbiddenException();
        if(current.version!=model.version)throw new ModelDuplicateException("Resource version conflict");
        if(!Objects.equals(current.string("projection_externalId"),model.string("projection_externalId")))throw new ScimMutabilityException("externalId is immutable");
        if(kind.equals("USER")){
            var resource=lifecycle.getUser(scope,model.id);
            if(model.active()&&!current.active())resource=lifecycle.setActive(scope,model.id,true,resource.version());
            if(!profile(current).equals(profile(model)))resource=lifecycle.updateProfile(scope,model.id,profile(model),resource.version());
            if(!model.active())lifecycle.setActive(scope,model.id,false,resource.version());
        }else lifecycle.updateGroup(scope,model.id,model.string("displayName"),memberIds(model),model.version);
        return get(kind,model.id);
    }catch(ProvisioningException e){throw translate(e);}}
    public void delete(String kind,ScimProjection model){authorize(kind,true);try{if(kind.equals("USER"))lifecycle.deleteUser(scope,model.id,model.version);else lifecycle.deleteGroup(scope,model.id,model.version);}catch(ProvisioningException e){throw translate(e);}}
    private static ProvisioningService.UserProfile profile(ScimProjection model){String email=null;Object emails=model.values.get("emails");if(emails instanceof List<?> list&&!list.isEmpty())email=((Email)list.get(0)).getValue();return new ProvisioningService.UserProfile(model.string("userName"),email,model.string("name.givenName"),model.string("name.familyName"));}
    private static Set<String> memberIds(ScimProjection model){Set<String> ids=new HashSet<>();for(Member member:ScopedScimSchema.members(model)){if(member.getValue()==null||member.getValue().isBlank()||(member.getType()!=null&&!"User".equalsIgnoreCase(member.getType())))throw new ModelValidationException("Only owned User members are supported");ids.add(member.getValue());}return ids;}
    private static RuntimeException translate(ProvisioningException e){String code=e.getMessage();if(code.equals("default_group_policy_conflict"))return new DefaultGroupConflict();if(code.startsWith("invalid_"))return new ModelValidationException(code);if(code.contains("conflict")||code.equals("native_account_disabled"))return new ModelDuplicateException(code);return new ForbiddenException();}
}
