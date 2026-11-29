package us.illimite.keycloak.scim.repositories.directory;

import static us.illimite.keycloak.scim.repositories.provisioning.KeycloakProvisioningNativeAccess.MAX_GROUP_DEPTH;

import org.keycloak.scim.resource.spi.ScimResourceTypeProvider;
import java.util.*;
import jakarta.persistence.EntityManager;
import jakarta.persistence.TypedQuery;
import jakarta.persistence.criteria.CriteriaQuery;
import jakarta.persistence.criteria.Root;
import org.hibernate.query.criteria.HibernateCriteriaBuilder;
import org.keycloak.connections.jpa.util.JpaUtils;
import org.keycloak.models.AdminRoles;
import org.keycloak.models.GroupModel;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakSessionFactory;
import org.keycloak.organization.OrganizationProvider;
import org.keycloak.organization.jpa.JpaOrganizationProviderFactory;
import org.keycloak.models.ModelValidationException;
import org.keycloak.models.jpa.entities.GroupEntity;
import org.keycloak.scim.model.filter.ScimJPAPredicateEvaluator;
import org.keycloak.scim.protocol.ForbiddenException;
import org.keycloak.scim.resource.group.Member;
import org.keycloak.scim.resource.spi.ScimPatchException;
import org.keycloak.scim.resource.spi.SearchOptions;
import org.keycloak.scim.resource.user.Email;
import org.keycloak.services.DefaultPermissions;
import org.keycloak.storage.UserStorageProvider;

import us.illimite.keycloak.scim.models.ProvisioningScope;
import us.illimite.keycloak.scim.models.db.ProvisionedResourceEntity;

/** Read-only relational counterpart of the native ownership checks. No directory entities enter the
 * persistence context. The same filtered relation supplies the count and the ordered resource page. */
public final class ScopedDirectoryQuery {
    private static final String SCOPE = "p.realmId=:realm and p.connectionId=:connection and p.kind=:kind and p.deleted=false";
    private static final String USERS = " from ProvisionedResourceEntity p join UserEntity u on u.id=p.nativeId and u.realmId=p.realmId ";
    private static final String GROUPS = " from ProvisionedResourceEntity p join GroupEntity g on g.id=p.nativeId and g.realm=p.realmId ";
    private static final String MEMBER_OWNERSHIP = " left join ProvisionedResourceEntity owned on owned.nativeId=m.user.id"
            +" and owned.connectionId=:connection and owned.realmId=:realm and owned.kind='USER' and owned.deleted=false";
    private final EntityManager em;
    private final KeycloakSession session;
    private final ProvisioningScope scope;
    private final String kind;
    private final SearchOptions options;
    private final ScimResourceTypeProvider<?> provider;
    private String allowedRole;
    private String rootGroup;
    private boolean recursiveGroups;
    // A shallow plan rejects ancestry beyond the parent if the hierarchy changes during a request.
    private String unsafeAncestorsBeyondParent = "parent.parentId<>:top";
    private static final String PARENT_JOIN =
            " left join GroupEntity parent on parent.id=h.parentId and parent.realm=h.realm ";
    // Walk only role-free branches; cycles have no root. Match the native check's maximum of 256 ancestors.
    private static final String SAFE_TREE = "with SafeGroups as ("
            +"select g.id as gid,1 as depth from GroupEntity g where g.realm=:realm and (g.parentId is null or g.parentId=:top)"
            +" and not exists (select 1 from GroupRoleMappingEntity r where r.group.id=g.id) union all "
            +"select child.id as gid,parent.depth+1 as depth from SafeGroups parent join GroupEntity child on child.parentId=parent.gid "
            +"where child.realm=:realm and parent.depth<"+MAX_GROUP_DEPTH+" and not exists (select 1 from GroupRoleMappingEntity r where r.group.id=child.id)) ";

    ScopedDirectoryQuery(EntityManager em, KeycloakSession session, ProvisioningScope scope, String kind,
                         SearchOptions options, ScimResourceTypeProvider<?> provider) {
        this.em=em; this.session=session; this.scope=scope; this.kind=kind; this.options=options; this.provider=provider;
    }

    /** Reuse the hierarchy plan for this request. Memberships, role mappings and the current default
     * role are checked again in each call, including after a native group change. */
    public static java.util.function.Function<String,Optional<Boolean>> userVisibility(
            EntityManager em,KeycloakSession session,ProvisioningScope scope) {
        var directory=new ScopedDirectoryQuery(em,session,scope,"USER",SearchOptions.builder().build(),null);
        if(!directory.supportsNativeTables())return id->Optional.empty();
        return nativeId->{
            var context=session.getContext();
            if(context.getPermissions()==null||context.getPermissions().getClass()!=DefaultPermissions.class)return Optional.empty();
            directory.resolveDefaultRole();
            String hql="select p.id"+USERS+" where "+SCOPE+" and p.nativeId=:user and "+directory.visibleUser("p","u");
            return Optional.of(!directory.query(hql,String.class).setParameter("user",nativeId).setMaxResults(1).getResultList().isEmpty());
        };
    }

    private void resolveDefaultRole() {
        var role=session.getContext().getRealm().getDefaultRole();
        allowedRole=role!=null&&!AdminRoles.isAdminRoleOrComposite(role)?role.getId():null;
    }

    boolean supportsNativeTables() {
        var context=session.getContext();
        var realm=context.getRealm();
        if(context.getPermissions()==null || context.getPermissions().getClass()!=DefaultPermissions.class) return false;
        // Federated providers can contribute live group members that are absent from native JPA tables.
        if(kind.equals("GROUP") && realm.getComponentsStream(realm.getId(),UserStorageProvider.class.getName()).findAny().isPresent())
            return false;
        resolveDefaultRole();
        if(!usesNativeOrganizationStorage(session.getKeycloakSessionFactory()))return false;
        if(!scope.realmWide()) {
            var orgs=session.getProvider(OrganizationProvider.class);
            rootGroup=orgs.getOrganizationGroup(orgs.getById(scope.organizationId())).getId();
        }
        // Native directory groups are top-level or children of an organization root. Most searches
        // can check the group and its parent by primary key, without constructing the realm's group tree.
        var dialect=em.getEntityManagerFactory().unwrap(org.hibernate.engine.spi.SessionFactoryImplementor.class)
                .getJdbcServices().getDialect().getClass();
        if(dialect==org.hibernate.dialect.MySQLDialect.class) {
            unsafeAncestorsBeyondParent=mySqlUnsafeAncestors();
            return true;
        }
        boolean deep=hasNestedGrandchildren();
        if(!deep && kind.equals("USER"))return true;
        recursiveGroups=deep && supportsRecursiveGroups(dialect);
        return supportsRecursiveGroups(dialect);
    }

    public static boolean usesNativeOrganizationStorage(KeycloakSessionFactory factories) {
        var selected=factories.getProviderFactory(OrganizationProvider.class);
        if(selected==null)return false;
        if(selected.getClass()==JpaOrganizationProviderFactory.class)return true;
        // The optional stock cache resolves its delegate by ID. Extensions can replace even the "jpa" factory.
        if(!selected.getClass().getName().equals("org.keycloak.models.cache.infinispan.organization.InfinispanOrganizationProviderFactory"))
            return false;
        var delegate=factories.getProviderFactory(OrganizationProvider.class,"jpa");
        return delegate!=null && delegate.getClass()==JpaOrganizationProviderFactory.class;
    }

    static boolean supportsRecursiveGroups(Class<?> dialect) {
        return dialect==org.hibernate.dialect.PostgreSQLDialect.class || dialect==org.hibernate.dialect.H2Dialect.class;
    }

    private boolean hasNestedGrandchildren() {
        return !em.createQuery("select h.id from GroupEntity h "+PARENT_JOIN
                        +" where h.realm=:realm and parent.parentId<>:top",String.class)
                .setParameter("realm",scope.realmId()).setParameter("top",GroupEntity.TOP_PARENT_ID)
                .setMaxResults(1).getResultList().isEmpty();
    }

    // The MySQL Hibernate translator can inline HQL CTEs but cannot inline a recursive one.
    // Walk upward by primary key only for a candidate with a grandparent. Starting at depth three
    // accounts for the candidate and its parent, whose role mappings are checked in grantsRoles.
    private String mySqlUnsafeAncestors() {
        String groups=JpaUtils.getTableNameForNativeQuery("KEYCLOAK_GROUP",em);
        String roles=JpaUtils.getTableNameForNativeQuery("GROUP_ROLE_MAPPING",em);
        String reachesRoot="""
                exists (with recursive ancestors(parent_id,depth) as (
                    select g.parent_group,3 from %1$s g where g.id=? and g.realm_id=?
                      and not exists (select 1 from %2$s r where r.group_id=g.id)
                    union all
                    select g.parent_group,a.depth+1 from ancestors a join %1$s g on g.id=a.parent_id
                    where g.realm_id=? and a.depth<%3$s
                      and not exists (select 1 from %2$s r where r.group_id=g.id)
                ) select 1 from ancestors where parent_id is null or parent_id=?)
                """.formatted(groups,roles,MAX_GROUP_DEPTH).strip();
        return "parent.parentId<>:top and cast(sql('"+reachesRoot.replace("'","''")
                +"',parent.parentId,:realm,:realm,:top) as Boolean)=false";
    }

    /** Any mapping in the ancestry is authority, including a non-admin role. */
    private String grantsRoles(String groupId) {
        if(recursiveGroups)return "not exists (select 1 from SafeGroups allowed where allowed.gid="+groupId+")";
        return "exists (select 1 from GroupEntity h "+PARENT_JOIN+" where h.id="+groupId
                +" and ((h.parentId<>:top and parent.id is null) or ("+unsafeAncestorsBeyondParent+")"
                +" or exists (select 1 from GroupRoleMappingEntity r"
                +" where r.group.id in (h.id,parent.id))))";
    }

    private String visibleUser(String binding,String user) {
        String roles="not exists (select 1 from UserRoleMappingEntity d where d.user.id="+user+".id"
                +(allowedRole==null?"":" and d.roleId<>:allowedRole")+")";
        String foreignRealmGroup=scope.realmWide()?"":" or (ug.type<>:orgType and not exists"
                +" (select 1 from RealmEntity realm join realm.defaultGroupIds def where realm.id=:realm and def=ug.id))";
        String groups="not exists (select 1 from UserGroupMembershipEntity membership join GroupEntity ug"
                +" on ug.id=membership.groupId and ug.realm=:realm where membership.user.id="+user+".id"
                +" and ("+grantsRoles("ug.id")+foreignRealmGroup+"))";
        String membership=scope.realmWide()?"":" and ("+binding+".active=false or exists (select 1 from UserGroupMembershipEntity orgMember"
                +" where orgMember.user.id="+user+".id and orgMember.groupId=:orgRoot))";
        return user+".realmId=:realm and "+user+".federationLink is null and "+user+".serviceAccountClientLink is null"
                +" and "+roles+" and "+groups+membership;
    }

    private String visibleGroup() {
        String location=scope.realmWide()?"g.type=:realmType and (g.parentId is null or g.parentId=:top)"
                :"g.type=:orgType and g.organization.id=:org and g.id<>:orgRoot";
        return SCOPE+" and "+location+" and not "+grantsRoles("g.id");
    }

    ScopedScimBackend.Page page() {
        if(kind.equals("USER")) {
            String relation=USERS+" where "+SCOPE+" and "+visibleUser("p","u");
            // Include the first ranked row as a count carrier, even for count=0 or an offset past the end.
            String ranked="RankedUsers as (select p.id as sid,p.externalId as externalId,p.version as version,"
                    +"u.username as username,u.firstName as givenName,u.lastName as familyName,u.email as email,"
                    +"p.active as active,u.enabled as enabled,count(*) over(order by p.id rows unbounded preceding) as pos,"
                    +"count(*) over() as total"+relation+") ";
            String hql="select r.sid,r.externalId,r.version,r.username,r.givenName,r.familyName,r.email,r.active,r.enabled,r.pos,r.total "
                    +"from RankedUsers r where r.pos=1 or (r.pos>:offset and r.pos<=:last) order by r.pos";
            var rows=filteredCteQuery(ranked+hql,"RankedUsers")
                    .setParameter("offset",(long)ScopedScimBackend.offset(options))
                    .setParameter("last",(long)ScopedScimBackend.offset(options)+ScopedScimBackend.limit(options)).getResultList();
            long total=rows.isEmpty()?0:((Number)rows.get(0)[10]).longValue();
            var page=rows.stream().filter(r->((Number)r[9]).longValue()>ScopedScimBackend.offset(options))
                    .limit(ScopedScimBackend.limit(options)).map(ScopedDirectoryQuery::userProjection).toList();
            return new ScopedScimBackend.Page(page,total);
        }

        // Reject oversized native groups before expanding their user visibility graph, even for a count-only search.
        String oversized="select p.id"+GROUPS+" join UserGroupMembershipEntity edge on edge.groupId=g.id where "+visibleGroup()
                +" group by p.id having count(edge.user.id)>"+KeycloakScopedScimBackend.MAX_GROUP_MEMBERS;
        if(!query(oversized,String.class).setMaxResults(1).getResultList().isEmpty())throw new ModelValidationException("invalid_members");
        return groupPage();
    }

    /** Filter the groups first, then classify their members once, even when one person is in many groups.
     * Missing ownership or a visible inactive member rejects the search (2). A hidden member hides
     * its group (1). The limit on an individual group's size applies before count or pagination (3).
     * Carry empty groups through the aggregate so neither summary nor page has to join two unindexed CTEs. */
    private String memberStates() {
        return "MatchingGroups as materialized (select p.id as sid,g.id as gid"
                +GROUPS+" where "+visibleGroup()+"), "
                +"MemberEdges as materialized (select g.sid as groupSid,m.user.id as uid,owned.id as sid"
                +" from MatchingGroups g left join UserGroupMembershipEntity m on m.groupId=g.gid"+MEMBER_OWNERSHIP+"), "
                +"VisibleUsers as materialized (select b.id as sid,case when b.active=true and u.enabled=true then 1 else 0 end as active"
                +" from ProvisionedResourceEntity b join UserEntity u on u.id=b.nativeId where b.realmId=:realm and b.connectionId=:connection"
                +" and b.kind='USER' and b.deleted=false and b.id in (select e.sid from MemberEdges e) and "+visibleUser("b","u")+"), "
                +"MemberState as (select e.groupSid as sid,case when count(e.uid)>"+KeycloakScopedScimBackend.MAX_GROUP_MEMBERS
                +" then 3 else max(case when e.uid is null then 0 when e.sid is null or v.active=0 then 2"
                +" when v.sid is null then 1 else 0 end) end as failure"
                +" from MemberEdges e left join VisibleUsers v on v.sid=e.sid group by e.groupSid) ";
    }

    private ScopedScimBackend.Page groupPage() {
        // A summary always has one row. Its left join carries the total and any validation failure even
        // when the requested slice is empty. Count, projected member IDs and page share one SQL snapshot.
        String page=memberStates()+", Summary as (select sum(case when state.failure=0 then 1L else 0L end) as total,"
                +"max(state.failure) as failure from MemberState state), "
                +"PageGroups as (select state.sid as sid from MemberState state where state.failure=0"
                +" order by state.sid offset :offset rows fetch first :pageSize rows only) ";
        String hql="select p.id,p.externalId,p.version,g.name,owned.id,s.total,s.failure from Summary s"
                +" left join PageGroups pg on 1=1 left join ProvisionedResourceEntity p on p.id=pg.sid"
                +" left join GroupEntity g on g.id=p.nativeId"
                +" left join UserGroupMembershipEntity m on m.groupId=g.id"+MEMBER_OWNERSHIP+" order by p.id,owned.id";
        var rows=filteredCteQuery(page+hql,"MatchingGroups")
                .setParameter("offset",ScopedScimBackend.offset(options)).setParameter("pageSize",ScopedScimBackend.limit(options))
                .setMaxResults(KeycloakScopedScimBackend.MAX_GROUP_EDGES+ScopedScimBackend.limit(options)+1).getResultList();
        Object[] summary=rows.get(0);
        if(Integer.valueOf(3).equals(summary[6]))throw new ModelValidationException("invalid_members");
        if(Integer.valueOf(2).equals(summary[6]))throw new ForbiddenException();
        long total=summary[5]==null?0:((Number)summary[5]).longValue();
        Map<String,ScimProjection> groups=new LinkedHashMap<>();
        List<Member> members=null;
        int edges=0;
        for(var row:rows) {
            String id=(String)row[0];
            if(id==null)continue;
            if(!groups.containsKey(id)) {
                var group=projection(row); group.put("displayName",row[3]);
                members=new ArrayList<>(); group.put("members",members); groups.put(id,group);
            }
            if(row[4]!=null) {
                if(++edges>KeycloakScopedScimBackend.MAX_GROUP_EDGES) throw new ScimPatchException("Request a smaller group page");
                if(members.size()>=KeycloakScopedScimBackend.MAX_GROUP_MEMBERS) throw new ScimPatchException("Group exceeds 1000 members");
                var member=new Member(); member.setValue((String)row[4]); member.setType("User"); members.add(member);
            }
        }
        return new ScopedScimBackend.Page(List.copyOf(groups.values()),total);
    }

    private static ScimProjection projection(Object[] row) {
        var result=new ScimProjection((String)row[0]); result.put("projection_externalId",row[1]);
        result.version=(Long)row[2]; return result;
    }
    private static ScimProjection userProjection(Object[] row) {
        var result=projection(row);
        result.put("userName",row[3]); result.put("name.givenName",row[4]); result.put("name.familyName",row[5]);
        if(row[6]!=null) {var email=new Email(); email.setValue((String)row[6]); email.setPrimary(true); result.put("emails",List.of(email));}
        result.put("projection_active",(Boolean)row[7] && (Boolean)row[8]); return result;
    }

    List<DirectoryCandidate> candidates(String after,int limit) {
        String seek=after==null?"":" and p.id>:after";
        var query=query(DirectoryCandidate.select(kind)+" where "+SCOPE+seek+" order by p.id",Object[].class);
        if(after!=null)query.setParameter("after",after);
        return query.setMaxResults(limit).getResultList().stream().map(DirectoryCandidate::from).toList();
    }

    /** Let Keycloak compile the client filter against the projection root, including native attribute subqueries. */
    private <T> TypedQuery<T> query(String hql,Class<T> type) {
        var cb=(HibernateCriteriaBuilder)em.getCriteriaBuilder();
        var criteria=cb.createQuery(recursiveGroups && hql.contains("from SafeGroups")?SAFE_TREE+hql:hql,type);
        applyFilter(cb,criteria);
        return bind(em.createQuery(criteria));
    }

    private TypedQuery<Object[]> filteredCteQuery(String hql,String filteredRelation) {
        var cb=(HibernateCriteriaBuilder)em.getCriteriaBuilder();
        String with=recursiveGroups?SAFE_TREE+", ":"with ";
        var criteria=cb.createQuery(with+hql,Object[].class);
        applyFilter(cb,(CriteriaQuery<?>)criteria.getCteCriteria(filteredRelation).getCteDefinition());
        return bind(em.createQuery(criteria));
    }

    private void applyFilter(HibernateCriteriaBuilder cb,CriteriaQuery<?> criteria) {
        if(options.getFilterContext()==null)return;
        Root<?> projection=criteria.getRoots().stream().filter(r->r.getJavaType()==ProvisionedResourceEntity.class).findFirst().orElseThrow();
        var filter=new ScimJPAPredicateEvaluator(provider,provider.getSchemas(),cb,criteria,projection,
                (attribute,value)->!attribute.toLowerCase(Locale.ROOT).contains("members")&&!attribute.toLowerCase(Locale.ROOT).contains("groups"));
        criteria.where(cb.and(criteria.getRestriction(),filter.visit(options.getFilterContext()).predicate()));
    }
    private <T> TypedQuery<T> bind(TypedQuery<T> query) {
        for(var parameter:query.getParameters()) {
            String name=parameter.getName();
            if(name==null)continue;
            switch(name) {
                case "realm" -> query.setParameter(name,scope.realmId());
                case "connection" -> query.setParameter(name,scope.connectionId());
                case "kind" -> query.setParameter(name,kind);
                case "top" -> query.setParameter(name,GroupEntity.TOP_PARENT_ID);
                case "allowedRole" -> query.setParameter(name,allowedRole);
                case "orgRoot" -> query.setParameter(name,rootGroup);
                case "org" -> query.setParameter(name,scope.organizationId());
                case "orgType" -> query.setParameter(name,GroupModel.Type.ORGANIZATION.intValue());
                case "realmType" -> query.setParameter(name,GroupModel.Type.REALM.intValue());
            }
        }
        return query;
    }
}
