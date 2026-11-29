/*
 * Copyright 2025 illimité
 * Licensed under the Apache License, Version 2.0.
 */
package us.illimite.keycloak.idpsetup.models.api;

import java.util.List;

import us.illimite.keycloak.idpsetup.models.profiles.RequiredClaimResult;

/** Probe verdict with optional session-only previews; stored proofs contain no claim values. */
public class IdentityProviderSetupProbeResult {
    public enum Verdict {
        NONE, TRANSIENT_FORMAT, STABLE_LIKELY, SUSPECT, STABLE_CONFIRMED,
        TRANSIENT_CONFIRMED, DIFFERENT_USER
    }

    private boolean available;
    private int run;
    private String providerType;
    private Verdict verdict;
    private Boolean subjectStable;
    private Boolean sameUser;
    private String messageCode;
    private Integer recordedAt;
    private Boolean requiredClaimsPassed;
    private List<RequiredClaimResult.Diagnostic> requiredClaimDiagnostics;
    private List<us.illimite.keycloak.idpsetup.models.probes.ProbeDetails> details;
    public List<us.illimite.keycloak.idpsetup.models.probes.ProbeDetails> getDetails() { return details; }
    public void setDetails(List<us.illimite.keycloak.idpsetup.models.probes.ProbeDetails> value) { details = value; }
    public Boolean getRequiredClaimsPassed() { return requiredClaimsPassed; }
    public void setRequiredClaimsPassed(Boolean value) { requiredClaimsPassed = value; }
    public List<RequiredClaimResult.Diagnostic> getRequiredClaimDiagnostics() { return requiredClaimDiagnostics; }
    public void setRequiredClaimDiagnostics(List<RequiredClaimResult.Diagnostic> value) { requiredClaimDiagnostics = value; }

    public boolean isAvailable() { return available; }
    public void setAvailable(boolean available) { this.available = available; }
    public int getRun() { return run; }
    public void setRun(int run) { this.run = run; }
    public String getProviderType() { return providerType; }
    public void setProviderType(String providerType) { this.providerType = providerType; }
    public Verdict getVerdict() { return verdict; }
    public void setVerdict(Verdict verdict) { this.verdict = verdict; }
    public Boolean getSubjectStable() { return subjectStable; }
    public void setSubjectStable(Boolean subjectStable) { this.subjectStable = subjectStable; }
    public Boolean getSameUser() { return sameUser; }
    public void setSameUser(Boolean sameUser) { this.sameUser = sameUser; }
    public String getMessageCode() { return messageCode; }
    public void setMessageCode(String messageCode) { this.messageCode = messageCode; }
    public Integer getRecordedAt() { return recordedAt; }
    public void setRecordedAt(Integer recordedAt) { this.recordedAt = recordedAt; }
}
