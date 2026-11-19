package us.illimite.keycloak.scim.provisioning.scim;
import java.util.*;
import java.util.stream.Stream;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.ModelValidationException;
import org.keycloak.scim.resource.*;
import org.keycloak.scim.resource.user.User;
import org.keycloak.scim.resource.spi.*;
import org.keycloak.scim.protocol.request.PatchRequest.PatchOperation;
import org.keycloak.scim.model.filter.ScimAttributeJpaExpressionResolver;
import org.keycloak.scim.resource.schema.attribute.Attribute;
import org.keycloak.models.jpa.entities.UserEntity;
import org.keycloak.models.jpa.entities.GroupEntity;
import jakarta.persistence.criteria.*;

/** Native HTTP/parser/schema/PATCH adapter. Persistence is exclusively delegated to the scoped lifecycle. */
public final class ScopedScimProvider<R extends ResourceTypeRepresentation> extends AbstractScimResourceTypeProvider<ScimProjection,R> implements ScimAttributeJpaExpressionResolver {
    private boolean defaultGroupConflict;
    boolean defaultGroupConflict() { return defaultGroupConflict; }
    ScopedScimBackend.WriteStatus writeStatus(){return backend.writeStatus();}
    private final Class<R> type;private final String kind;private final ScopedScimBackend backend;
    private SearchOptions lastOptions;private ScopedScimBackend.Page lastPage;
    // Native HTTP replaces Meta. Preserve only versions of these exact response objects, avoiding
    // another lifecycle read per returned group. No member authorization is cached here.
    private final Map<ResourceTypeRepresentation,String> renderedVersions=new IdentityHashMap<>();
    public ScopedScimProvider(KeycloakSession session,Class<R> type,ScopedScimBackend backend){super(session,new ScopedScimSchema<>(type));this.type=type;this.kind=type==User.class?"USER":"GROUP";this.backend=backend;}
    public Class<R> getResourceType(){return type;}
    protected String getRealmResourceType(){return kind;}
    @Override public org.keycloak.events.admin.ResourceType getAdminEventResourceType(){return type==User.class?org.keycloak.events.admin.ResourceType.USER:backend.realmWide()?org.keycloak.events.admin.ResourceType.GROUP:org.keycloak.events.admin.ResourceType.ORGANIZATION_GROUP;}
    protected boolean hasPermission(ScimProjection model,String resource,String permission){backend.authorize(kind,!Set.of("view","query").contains(permission.toLowerCase(Locale.ROOT)));return true;}
    protected ScimProjection getModel(String id){renderedVersions.clear();backend.authorize(kind,false);return id==null?null:backend.get(kind,id);}
    protected Stream<ScimProjection> getModels(SearchOptions options){
        renderedVersions.clear();
        return page(options).resources().stream();
    }
    private ScopedScimBackend.Page page(SearchOptions options){
        backend.authorize(kind,false);
        if(lastOptions!=options){lastPage=backend.query(kind,options,this);lastOptions=options;}
        return lastPage;
    }
    public Long count(SearchOptions options,int resourceSize){return page(options).total();}
    protected R onCreate(R resource){clearReadState();validate(resource);var model=new ScimProjection(null);populate(model,resource);defaultGroupConflict=false;
        try { return represent(backend.create(kind,model)); }
        catch (KeycloakScopedScimBackend.DefaultGroupConflict conflict) { defaultGroupConflict=true; throw conflict; }}
    @Override public R update(R resource){clearReadState();backend.authorize(kind,true);var old=getModel(resource.getId());if(old==null)throw new org.keycloak.scim.protocol.ForbiddenException();validate(resource);var model=new ScimProjection(old.id);model.version=old.version;model.put("projection_externalId",old.values.get("projection_externalId"));populate(model,resource);return represent(backend.update(kind,model));}
    protected R onUpdate(ScimProjection model,R resource){clearReadState();return represent(backend.update(kind,model));}
    @Override public void patch(R resource,List<PatchOperation> operations){clearReadState();backend.authorize(kind,true);if(operations==null)throw new ModelValidationException("Missing PATCH operations");if(operations.size()>MAX_PATCH_OPERATIONS)throw new ScimPatchException("PATCH exceeds 100 operations");var old=getModel(resource.getId());if(old==null)throw new org.keycloak.scim.protocol.ForbiddenException();var staged=new ScimProjection(old.id);staged.values.putAll(old.values);staged.version=old.version;applyPatch(resource,staged,operations);backend.update(kind,staged);}
    protected boolean onDelete(ScimProjection model){clearReadState();backend.delete(kind,model);return writeStatus()!=ScopedScimBackend.WriteStatus.MORE_MEMBERSHIPS;}
    private R represent(ScimProjection model){lastOptions=null;return createResourceTypeInstance(model,null,null);}
    @Override protected R createResourceTypeInstance(ScimProjection model,List<String> attrs,List<String> excluded){R result=super.createResourceTypeInstance(model,attrs,excluded);var meta=new org.keycloak.scim.resource.common.Meta();meta.setVersion(model.etag());result.setMeta(meta);renderedVersions.put(result,meta.getVersion());return result;}
    String consumeRenderedVersion(ResourceTypeRepresentation resource){return renderedVersions.remove(resource);}
    private void clearReadState(){lastOptions=null;lastPage=null;renderedVersions.clear();}
    private void validate(R resource){schemas.forEach(schema->schema.validate(resource));}
    public void close(){clearReadState();}
    public Expression<?> getAttributeExpression(Attribute<?,?> attribute,CriteriaBuilder cb,Root<?> root,Subquery<?> subquery){
        String name=attribute.getModelAttributeName();
        if("projection_id".equals(name)||"projection_externalId".equals(name)){
            var value=root.<String>get("projection_id".equals(name)?"id":"externalId");
            // MySQL VARCHAR equality may fold case or pad trailing spaces. Opaque SCIM identifiers
            // have byte-exact comparisons even on a database created with the default collation.
            var em=session.getProvider(org.keycloak.connections.jpa.JpaConnectionProvider.class).getEntityManager();
            var dialect=em.getEntityManagerFactory().unwrap(org.hibernate.engine.spi.SessionFactoryImplementor.class).getJdbcServices().getDialect();
            if(dialect instanceof org.hibernate.dialect.MySQLDialect)
                return ((org.hibernate.query.criteria.HibernateCriteriaBuilder)cb).sql("cast(? as binary)",String.class,value);
            return value;
        }
        if(kind.equals("USER")){
            String column=switch(name){case "userName"->"username";case "name.givenName"->"firstName";case "name.familyName"->"lastName";case "emails"->"email";case "projection_active"->"enabled";default->null;};
            if(column==null)return null;
            Root<UserEntity> user=subquery.from(UserEntity.class);subquery.where(cb.equal(user.get("id"),root.get("nativeId")),cb.equal(user.get("realmId"),root.get("realmId")));
            if(name.equals("projection_active"))return cb.<Boolean>selectCase().when(cb.and(cb.isTrue(root.get("active")),cb.isTrue(user.get("enabled"))),true).otherwise(false);
            return user.get(column);
        }
        if("displayName".equals(name)){Root<GroupEntity> group=subquery.from(GroupEntity.class);subquery.where(cb.equal(group.get("id"),root.get("nativeId")),cb.equal(group.get("realm"),root.get("realmId")));return group.get("name");}
        return null;
    }
}
