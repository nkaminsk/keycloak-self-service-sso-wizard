package us.illimite.keycloak.idpsetup.models.api;

import com.fasterxml.jackson.annotation.JsonInclude;

@JsonInclude(JsonInclude.Include.ALWAYS)
public record RealmNotificationState(boolean configured, String id, long revision, String url, boolean available) {}
