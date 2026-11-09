package us.illimite.keycloak.scim.rest;
import jakarta.ws.rs.core.Response;
public final class ScimApiException extends RuntimeException {
 private final String error;private final Response.Status status;
 public ScimApiException(String error,String message,Response.Status status){super(message);this.error=error;this.status=status;}
 public String getError(){return error;}public Response.Status getStatus(){return status;}
}
