package us.illimite.keycloak.scim.repositories.directory;

import org.keycloak.scim.resource.spi.ScimResourceTypeProvider;
import java.util.*;
import jakarta.persistence.*;
import org.keycloak.connections.jpa.JpaConnectionProvider;
import org.keycloak.models.*;
import org.keycloak.scim.resource.spi.*;
import org.keycloak.scim.resource.group.Member;
import org.keycloak.models.utils.KeycloakModelUtils;
import org.keycloak.scim.resource.user.Email;
import org.keycloak.scim.protocol.ForbiddenException;

import us.illimite.keycloak.scim.errors.DefaultGroupConflict;
import us.illimite.keycloak.scim.errors.ProvisioningException;
import us.illimite.keycloak.scim.models.ProvisioningResource;
import us.illimite.keycloak.scim.models.ProvisioningScope;
import us.illimite.keycloak.scim.models.ProvisioningScopes;
import us.illimite.keycloak.scim.models.ProvisioningUserProfile;
import us.illimite.keycloak.scim.repositories.provisioning.KeycloakProvisioningNativeAccess;
import us.illimite.keycloak.scim.repositories.provisioning.ProvisioningNativeAccess;
import us.illimite.keycloak.scim.repositories.provisioning.ProvisioningStore;
import us.illimite.keycloak.scim.services.ProvisioningService;

/** Connection SQL predicate and native filter run before safety validation, count, or pagination. */
public final class KeycloakScopedScimBackend implements ScopedScimBackend {
    private WriteStatus writeStatus=WriteStatus.COMPLETE;
    @Override public WriteStatus writeStatus(){return writeStatus;}
    public static final int MAX_GROUP_MEMBERS=1000;
    public static final int MAX_GROUP_EDGES=10000;
    public static final int MAX_GROUP_USERS=1000;
    private final KeycloakSession session;private final ProvisioningScope scope;private final ProvisioningStore store;
    private final ProvisioningService lifecycle;private final ProvisioningNativeAccess nativeAccess;private final EntityManager em;
    @FunctionalInterface interface BatchSessions {
        int read(java.util.function.ToIntFunction<ScopedModelDirectory> operation);
    }
    private final BatchSessions batches;
    public KeycloakScopedScimBackend(KeycloakSession session,ProvisioningScope scope,ProvisioningStore store,
                                     ProvisioningService lifecycle,ProvisioningNativeAccess nativeAccess) {
        this(session,scope,store,lifecycle,nativeAccess,null);
    }
    KeycloakScopedScimBackend(KeycloakSession session,ProvisioningScope scope,ProvisioningStore store,
                              ProvisioningService lifecycle,ProvisioningNativeAccess nativeAccess,BatchSessions batches) {
        this.session=session;this.scope=scope;this.store=store;this.lifecycle=lifecycle;this.nativeAccess=nativeAccess;
        this.em=session.getProvider(JpaConnectionProvider.class).getEntityManager();
        this.batches=batches==null?this::readInFreshSession:batches;
    }
    @Override public boolean realmWide(){return scope.realmWide();}
    public void authorize(String kind,boolean write){
        var row=store.lockConnection(scope);
        if(row==null||!scope.realmId().equals(row.realmId)||!Objects.equals(scope.organizationId(),row.organizationId)||!scope.connectionId().equals(row.id)||!"ACTIVE".equals(row.state)
            ||("USER".equals(kind)&&!row.usersAllowed())||("GROUP".equals(kind)&&!row.groupsAllowed()))throw new ForbiddenException();
        // The token may perform only the operations its connection's scopes name (a search POST is a read).
        var request=session.getContext().getHttpRequest();
        String operation=request==null?null:ProvisioningScopes.operation(request.getHttpMethod(),request.getUri()==null?null:request.getUri().getPath());
        if(operation==null||!row.allows(operation,kind))throw new ForbiddenException();
        try{nativeAccess.requireOrganization(scope);}catch(ProvisioningException denied){throw new ForbiddenException();}
    }
    public ScimProjection get(String kind,String id){
        authorize(kind,false);
        try{
            if(kind.equals("GROUP")){
                var resource=lifecycle.getGroup(scope,id);
                var page=new ScopedModelDirectory.NativePage(0,1);new ScopedModelDirectory(session,scope,nativeAccess).readGroups(List.of(new DirectoryCandidate(resource,null)),page);
                return page.resources.isEmpty()?null:page.resources.get(0);
            }
            var resource=lifecycle.getUser(scope,id);
            return new ScopedModelDirectory(session,scope,nativeAccess).userProjection(resource,resource.active());
        }catch(ProvisioningException e){if(ScopedModelDirectory.hidden(e))return null;throw translate(e);}
    }
    public Page query(String kind,SearchOptions options,ScimResourceTypeProvider<?> provider){
        authorize(kind,false);
        try { lifecycle.requireReadableConnection(scope,kind); }
        catch (ProvisioningException e) { throw translate(e); }
        var directory=new ScopedDirectoryQuery(em,session,scope,kind,options,provider);
        if(directory.supportsNativeTables()) return directory.page();

        // Custom permissions or external storage may supply facts outside the local tables. Seek through
        // filtered IDs once and run the native checks in bounded batches, retaining only the requested page.
        var page=new ScopedModelDirectory.NativePage(ScopedScimBackend.offset(options),ScopedScimBackend.limit(options));
        // A stock UserCacheSession retains every native UserModel looked up for the lifetime of its session.
        // Keep the authorization/lifecycle locks in the request and discard each batch's provider caches.
        int batchSize=128;
        String after=null;
        do {
            var candidates=directory.candidates(after,batchSize);
            if(candidates.isEmpty())break;
            for(int start=0;start<candidates.size();) {
                var remaining=candidates.subList(start,candidates.size());
                start+=batches.read(reader->reader.collect(kind,remaining,page));
            }
            after=candidates.size()==batchSize?candidates.get(candidates.size()-1).resource().id():null;
        } while(after!=null);
        return new Page(page.resources,page.total);
    }

    private int readInFreshSession(java.util.function.ToIntFunction<ScopedModelDirectory> operation) {
        var context=session.getContext();
        return KeycloakModelUtils.runJobInTransactionWithResult(session.getKeycloakSessionFactory(),context,nested->{
            var batchContext=nested.getContext();
            batchContext.setHttpRequest(context.getHttpRequest());
            batchContext.setHttpResponse(context.getHttpResponse());
            batchContext.setConnection(context.getConnection());
            batchContext.setBearerToken(context.getBearerToken());
            if(context.getOrganization()!=null) {
                var org=nested.getProvider(org.keycloak.organization.OrganizationProvider.class).getById(context.getOrganization().getId());
                if(org==null)throw new ForbiddenException();
                batchContext.setOrganization(org);
            }
            // Preserve request-specific permission policy, including custom implementations.
            var permissions=context.getPermissions();
            var nativeReader=new KeycloakProvisioningNativeAccess(nested,null,LockModeType.PESSIMISTIC_READ,permissions);
            nativeReader.requireOrganization(scope);
            return operation.applyAsInt(new ScopedModelDirectory(nested,scope,nativeReader));
        },"SCIM directory read");
    }
    public ScimProjection create(String kind,ScimProjection model){writeStatus=WriteStatus.COMPLETE;authorize(kind,true);try{
        ProvisioningResource result;
        if(kind.equals("USER"))result=lifecycle.createUser(scope,model.string("projection_externalId"),profile(model),(Boolean)model.values.get("projection_active"));
        else result=lifecycle.createGroup(scope,model.string("projection_externalId"),model.string("displayName"),memberIds(model));
        var created = get(kind,result.id());
        if (created == null) {
            nativeAccess.rollbackOnly();
            throw new ModelDuplicateException("Created resource is outside the connection's management policy");
        }
        if(result.offboarding())writeStatus=WriteStatus.MORE_MEMBERSHIPS;
        return created;
    }catch(ProvisioningException e){throw writeFailure(e);}}
    public ScimProjection update(String kind,ScimProjection model){writeStatus=WriteStatus.COMPLETE;authorize(kind,true);try{
        var current=get(kind,model.id);if(current==null)throw new ForbiddenException();
        if(current.version!=model.version)throw new ModelDuplicateException("Resource version conflict");
        if(!Objects.equals(current.string("projection_externalId"),model.string("projection_externalId")))throw new ScimMutabilityException("externalId is immutable");
        if(kind.equals("USER")){
            var resource=lifecycle.getUser(scope,model.id);
            if(model.active()&&(!current.active()||resource.offboarding()))resource=lifecycle.setActive(scope,model.id,true,resource.version());
            if(!profile(current).equals(profile(model))){
                if(!model.active()&&!lifecycle.prepareProfileAndSuspension(scope,model.id,profile(model),resource.version())){
                    writeStatus=WriteStatus.MORE_MEMBERSHIPS;
                    return current;
                }
                resource=lifecycle.updateProfile(scope,model.id,profile(model),resource.version());
            }
            if(!model.active()&&lifecycle.setActive(scope,model.id,false,resource.version()).offboarding())
                writeStatus=WriteStatus.MORE_MEMBERSHIPS;
        }else lifecycle.updateGroup(scope,model.id,model.string("displayName"),memberIds(model),model.version);
        return get(kind,model.id);
    }catch(ProvisioningException e){throw writeFailure(e);}}
    public void delete(String kind,ScimProjection model){
        writeStatus=WriteStatus.COMPLETE;authorize(kind,true);
        try{
            if(kind.equals("USER")){
                if(!lifecycle.deleteUser(scope,model.id,model.version))writeStatus=WriteStatus.MORE_MEMBERSHIPS;
            }else lifecycle.deleteGroup(scope,model.id,model.version);
        }catch(ProvisioningException e){throw writeFailure(e);}
    }
    private RuntimeException writeFailure(ProvisioningException failure){
        if("realm_account_ownership_conflict".equals(failure.getMessage()))writeStatus=WriteStatus.REALM_OWNERSHIP_CONFLICT;
        return translate(failure);
    }
    private static ProvisioningUserProfile profile(ScimProjection model){String email=null;Object emails=model.values.get("emails");if(emails instanceof List<?> list&&!list.isEmpty())email=((Email)list.get(0)).getValue();return new ProvisioningUserProfile(model.string("userName"),email,model.string("name.givenName"),model.string("name.familyName"));}
    private static Set<String> memberIds(ScimProjection model){Set<String> ids=new HashSet<>();for(Member member:model.members()){if(member.getValue()==null||member.getValue().isBlank()||(member.getType()!=null&&!"User".equalsIgnoreCase(member.getType())))throw new ModelValidationException("Only owned User members are supported");ids.add(member.getValue());}return ids;}
    static RuntimeException translate(ProvisioningException e){String code=e.getMessage();if(code.equals("default_group_policy_conflict"))return new DefaultGroupConflict();if(code.startsWith("invalid_"))return new ModelValidationException(code);if(code.contains("conflict")||code.equals("native_account_disabled"))return new ModelDuplicateException(code);return new ForbiddenException();}
}
