package us.illimite.keycloak.scim.provisioning.scim;
import java.util.*;
import jakarta.persistence.*;
import org.keycloak.connections.jpa.JpaConnectionProvider;
import org.keycloak.models.*;
import org.keycloak.scim.resource.spi.*;
import org.keycloak.scim.resource.group.Member;
import org.keycloak.scim.resource.user.Email;
import org.keycloak.scim.model.filter.ScimJPAPredicateEvaluator;
import org.keycloak.scim.protocol.ForbiddenException;

import us.illimite.keycloak.scim.provisioning.*;

/** Connection SQL predicate and native filter run before safety validation, count, or pagination. */
public final class KeycloakScopedScimBackend implements ScopedScimBackend {
    public static final int MAX_CANDIDATES=1000;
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
        if(kind.equals("GROUP")){var groups=readGroups(List.of(id));return groups.isEmpty()?null:groups.get(0);}
        try{
            var resource=kind.equals("USER")?lifecycle.getUser(scope,id):lifecycle.getGroup(scope,id);
            var result=new ScimProjection(resource.id());result.version=resource.version();result.put("projection_externalId",resource.externalId());
            if(kind.equals("USER")){
                UserModel user=session.users().getUserById(session.getContext().getRealm(),resource.nativeId());if(user==null)return null;
                result.put("userName",user.getUsername());result.put("name.givenName",user.getFirstName());result.put("name.familyName",user.getLastName());result.put("projection_active",resource.active());
                if(user.getEmail()!=null){Email email=new Email();email.setValue(user.getEmail());email.setPrimary(true);result.put("emails",List.of(email));}
            }
            return result;
        }catch(ProvisioningException e){if(Set.of("not_found","user_not_manageable","membership_drift").contains(e.getMessage()))return null;throw translate(e);}
    }
    private record GroupRead(ScimProjection projection,Set<String> nativeMembers) {}
    /** Preflight the whole graph before locking any user. All reuse is local to this read; writes
     * and later reads always revalidate. Never return a partial total after a budget failure. */
    private List<ScimProjection> readGroups(List<String> ids){
        List<GroupRead> groups=new ArrayList<>();Set<String> nativeIds=new HashSet<>();int edges=0;
        for(String id:ids){
            try{
                var resource=lifecycle.getGroup(scope,id);
                var group=session.groups().getGroupById(session.getContext().getRealm(),resource.nativeId());if(group==null)continue;
                var members=nativeAccess.groupMembers(scope,resource.nativeId());enforceLimit(members.size());
                edges+=members.size();
                if(edges>MAX_GROUP_EDGES)throw groupWorkLimit();
                nativeIds.addAll(members);if(nativeIds.size()>MAX_GROUP_USERS)throw groupWorkLimit();
                var projection=new ScimProjection(resource.id());projection.version=resource.version();
                projection.put("projection_externalId",resource.externalId());projection.put("displayName",group.getName());
                groups.add(new GroupRead(projection,Set.copyOf(members)));
            }catch(ProvisioningException e){if(!hidden(e))throw translate(e);}
        }
        Map<String,String> owned=new HashMap<>();for(var row:scopedMemberRows(nativeIds))owned.put(row.nativeId,row.id);
        Map<String,Boolean> validated=new HashMap<>();List<ScimProjection> result=new ArrayList<>();
        for(var group:groups){
            List<Member> members=new ArrayList<>();boolean visible=true;
            for(String nativeId:group.nativeMembers()){
                String ownedId=owned.get(nativeId);if(ownedId==null)throw new ForbiddenException();
                if(!validated.containsKey(ownedId)){
                    try{if(!lifecycle.getUser(scope,ownedId).active())throw new ForbiddenException();validated.put(ownedId,true);}
                    catch(ProvisioningException e){if(!hidden(e))throw translate(e);validated.put(ownedId,false);}
                }
                if(!validated.get(ownedId)){visible=false;break;}
                Member member=new Member();member.setValue(ownedId);member.setType("User");members.add(member);
            }
            if(visible){members.sort(Comparator.comparing(Member::getValue));group.projection().put("members",members);result.add(group.projection());}
        }
        return result;
    }
    private static boolean hidden(ProvisioningException e){return Set.of("not_found","user_not_manageable","membership_drift").contains(e.getMessage());}
    private static ScimPatchException groupWorkLimit(){return new ScimPatchException("Group query exceeds the supported work limit; narrow the filter");}
    private List<ProvisionedResourceEntity> scopedMemberRows(Set<String> nativeIds){
        if(nativeIds.isEmpty())return List.of();enforceLimit(nativeIds.size());
        var rows=em.createQuery("select p from ProvisionedResourceEntity p where p.realmId=:realm and p.connectionId=:connection and p.kind='USER' and p.nativeId in :nativeIds and p.deleted=false",ProvisionedResourceEntity.class)
            .setParameter("realm",scope.realmId()).setParameter("connection",scope.connectionId()).setParameter("nativeIds",nativeIds).setMaxResults(MAX_CANDIDATES+1).getResultList();
        enforceLimit(rows.size());return rows;
    }
    public static void enforceLimit(int size){if(size>MAX_CANDIDATES)throw new ScimPatchException("Query exceeds 1000 candidates; narrow the filter");}
    public List<ScimProjection> query(String kind,SearchOptions options,ScopedScimProvider<?> provider){
        authorize(kind,false);var cb=em.getCriteriaBuilder();var query=cb.createQuery(ProvisionedResourceEntity.class);var root=query.from(ProvisionedResourceEntity.class);
        var ownership=cb.and(cb.equal(root.get("realmId"),scope.realmId()),cb.equal(root.get("connectionId"),scope.connectionId()),cb.equal(root.get("kind"),kind),cb.isFalse(root.get("deleted")));
        if(options.getFilterContext()!=null)ownership=cb.and(ownership,new ScimJPAPredicateEvaluator(provider,provider.getSchemas(),cb,query,root,(attribute,value)->!attribute.toLowerCase(java.util.Locale.ROOT).contains("members")&&!attribute.toLowerCase(java.util.Locale.ROOT).contains("groups")).visit(options.getFilterContext()).predicate());
        query.select(root).where(ownership).orderBy(cb.asc(root.get("id")));
        var candidates=em.createQuery(query).setMaxResults(MAX_CANDIDATES+1).getResultList();enforceLimit(candidates.size());
        if(kind.equals("GROUP"))return readGroups(candidates.stream().map(candidate->candidate.id).toList());
        List<ScimProjection> result=new ArrayList<>();for(var candidate:candidates){var projection=get(kind,candidate.id);if(projection!=null)result.add(projection);}return result;
    }
    public ScimProjection create(String kind,ScimProjection model){authorize(kind,true);try{
        ProvisioningService.Resource result;
        if(kind.equals("USER")){result=lifecycle.createUser(scope,model.string("projection_externalId"),profile(model));if(!model.active())result=lifecycle.setActive(scope,result.id(),false,result.version());}
        else result=lifecycle.createGroup(scope,model.string("projection_externalId"),model.string("displayName"),memberIds(model));
        return get(kind,result.id());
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
    private static RuntimeException translate(ProvisioningException e){String code=e.getMessage();if(code.startsWith("invalid_"))return new ModelValidationException(code);if(code.contains("conflict")||code.equals("native_account_disabled"))return new ModelDuplicateException(code);return new ForbiddenException();}
}
