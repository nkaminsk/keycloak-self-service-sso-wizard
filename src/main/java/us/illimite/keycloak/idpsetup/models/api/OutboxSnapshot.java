package us.illimite.keycloak.idpsetup.models.api;

import com.fasterxml.jackson.annotation.JsonInclude;
import us.illimite.keycloak.idpsetup.models.integrations.OutboxPolicy;

@JsonInclude(JsonInclude.Include.ALWAYS)
public record OutboxSnapshot(long pending, long retrying, long leased, long delivered, long failed, long expired,
                            Long oldestOutstandingAt, long oldestOutstandingAgeSeconds, long enabledDestinations,
                            long totalDestinations, OutboxPolicy policy) {}
