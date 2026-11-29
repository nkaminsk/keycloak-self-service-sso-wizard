package us.illimite.keycloak.idpsetup.models.api;

public record SetupRateLimits(int exchangePerMinute, int sessionPerMinute) {}
