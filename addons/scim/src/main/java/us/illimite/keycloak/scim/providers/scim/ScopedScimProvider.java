package us.illimite.keycloak.scim.providers.scim;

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
import jakarta.persistence.criteria.CriteriaBuilder;
import jakarta.persistence.criteria.Expression;
import jakarta.persistence.criteria.Root;
import jakarta.persistence.criteria.Subquery;

import us.illimite.keycloak.scim.errors.DefaultGroupConflict;
import us.illimite.keycloak.scim.repositories.directory.ScimProjection;
import us.illimite.keycloak.scim.repositories.directory.ScopedAttributeExpressions;
import us.illimite.keycloak.scim.repositories.directory.ScopedScimBackend;

/** Native HTTP/parser/schema/PATCH adapter. Persistence is exclusively delegated to the scoped lifecycle. */
public final class ScopedScimProvider<R extends ResourceTypeRepresentation> extends AbstractScimResourceTypeProvider<ScimProjection,R> implements ScimAttributeJpaExpressionResolver {
    private boolean defaultGroupConflict;
    public boolean defaultGroupConflict() { return defaultGroupConflict; }
    public ScopedScimBackend.WriteStatus writeStatus(){return backend.writeStatus();}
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
        catch (DefaultGroupConflict conflict) { defaultGroupConflict=true; throw conflict; }}
    @Override public R update(R resource){clearReadState();backend.authorize(kind,true);var old=getModel(resource.getId());if(old==null)throw new org.keycloak.scim.protocol.ForbiddenException();validate(resource);var model=new ScimProjection(old.getId());model.setVersion(old.version());model.put("projection_externalId",old.value("projection_externalId"));populate(model,resource);return represent(backend.update(kind,model));}
    protected R onUpdate(ScimProjection model,R resource){clearReadState();return represent(backend.update(kind,model));}
    @Override public void patch(R resource,List<PatchOperation> operations){clearReadState();backend.authorize(kind,true);if(operations==null)throw new ModelValidationException("Missing PATCH operations");if(operations.size()>MAX_PATCH_OPERATIONS)throw new ScimPatchException("PATCH exceeds 100 operations");var old=getModel(resource.getId());if(old==null)throw new org.keycloak.scim.protocol.ForbiddenException();var staged=new ScimProjection(old.getId());staged.copyValues(old);staged.setVersion(old.version());applyPatch(resource,staged,operations);backend.update(kind,staged);}
    protected boolean onDelete(ScimProjection model){clearReadState();backend.delete(kind,model);return writeStatus()!=ScopedScimBackend.WriteStatus.MORE_MEMBERSHIPS;}
    private R represent(ScimProjection model){lastOptions=null;return createResourceTypeInstance(model,null,null);}
    @Override protected R createResourceTypeInstance(ScimProjection model,List<String> attrs,List<String> excluded){R result=super.createResourceTypeInstance(model,attrs,excluded);var meta=new org.keycloak.scim.resource.common.Meta();meta.setVersion(model.etag());result.setMeta(meta);renderedVersions.put(result,meta.getVersion());return result;}
    public String consumeRenderedVersion(ResourceTypeRepresentation resource){return renderedVersions.remove(resource);}
    private void clearReadState(){lastOptions=null;lastPage=null;renderedVersions.clear();}
    private void validate(R resource){schemas.forEach(schema->schema.validate(resource));}
    public void close(){clearReadState();}
    @Override public Expression<?> getAttributeExpression(Attribute<?,?> attribute, CriteriaBuilder cb, Root<?> root, Subquery<?> subquery) {
        return ScopedAttributeExpressions.resolve(session, kind, attribute, cb, root, subquery);
    }
}
