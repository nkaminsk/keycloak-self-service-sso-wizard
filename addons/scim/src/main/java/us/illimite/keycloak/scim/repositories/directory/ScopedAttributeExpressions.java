package us.illimite.keycloak.scim.repositories.directory;

import jakarta.persistence.criteria.*;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.jpa.entities.GroupEntity;
import org.keycloak.models.jpa.entities.UserEntity;
import org.keycloak.scim.resource.schema.attribute.Attribute;

/** Mappings of supported SCIM filters onto the connection's projected native rows. */
public final class ScopedAttributeExpressions {
    private ScopedAttributeExpressions() {}

    public static Expression<?> resolve(KeycloakSession session, String kind, Attribute<?,?> attribute,CriteriaBuilder cb,Root<?> root,Subquery<?> subquery){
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
