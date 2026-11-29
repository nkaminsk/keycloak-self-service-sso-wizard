package us.illimite.keycloak.idpsetup.models.api;

public record UpdateRealmNotificationRequest(String expectedId, Long expectedRevision, String url) {}
