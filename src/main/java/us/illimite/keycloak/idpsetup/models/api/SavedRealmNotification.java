package us.illimite.keycloak.idpsetup.models.api;

import com.fasterxml.jackson.annotation.JsonInclude;

@JsonInclude(JsonInclude.Include.ALWAYS)
public record SavedRealmNotification(RealmNotificationState notification, String secret) {
    @Override
    public String toString() {
        return "Saved[notification=" + notification + ",secret=REDACTED]";
    }
}
