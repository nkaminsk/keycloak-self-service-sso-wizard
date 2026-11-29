import { ContextHelp } from "./ContextHelp";
import { useSetupActivity } from "./useSetupActivity";
import { TestDetails } from "./ProbeDetails";
import { ProvisioningPanel } from "./ProvisioningPanel";
import { IntroText } from "./IntroText";
import {
  ActionGroup,
  Alert,
  Button,
  Card,
  CardBody,
  FormGroup,
  ProgressStepper,
  ProgressStep,
  Spinner,
  Stack,
  StackItem,
  Title,
} from "@patternfly/react-core";
import { useEffect, useMemo, useRef, useState } from "react";
import {
  IdpSetupClient,
  rateLimitMessage,
  SetupApiError,
  type ActivationRequest,
  type ProbeResult,
  type SetupContext,
  type DraftView,
  type DraftRequest,
  type TargetInspection,
  type RegistrationDetails,
} from "./api";
import { buildMaintenancePayload, emptyMaintenance, selectedMaintenance, validateMaintenance, type MaintenanceData } from "./maintenance";
import { MaintenanceStep } from "./steps/MaintenanceStep";
import { resolveEnvironment } from "./config";
import { AppFrame } from "./AppFrame";
import { ActivateStep } from "./steps/ActivateStep";
import { MappersStep } from "./steps/MappersStep";
import { MetadataStep } from "./steps/MetadataStep";
import { ServiceProviderDetailsStep } from "./steps/ServiceProviderDetailsStep";
import { BrokerDetails } from "./steps/BrokerDetails";
import { WelcomeStep } from "./steps/WelcomeStep";
import {
  hasErrors,
  isStrictProbeConfirmed,
  validateActivateStep,
  validateIdentityProviderStep,
  validateMappingStep,
  validateRotationStep,
  type FieldErrors,
} from "./validation";
import {
  policyMappersFor,
  emptyWizardData,
  buildCreatePayload,
  buildRotationPayload,
  type ProviderType,
  type WizardData,
} from "./wizard";

const IDP_STEP = 2;
const MAPPING_STEP = 3;

const STEP_LABELS = [
  "Choose connection",
  "Create application",
  "Configure connection",
  "Map claims",
  "Test sign-in",
];
const TEST_STEP = 4;
const ACTIVATE_STEP = TEST_STEP;
const PROBE_POLL_LIMIT = 40;
const PROBE_POLL_INTERVAL_MS = 2_000;
const PROBE_CANCELLED_MESSAGE = "Sign-in was cancelled. Run the test again when you are ready.";

export const App = () => {
  const env = useMemo(() => resolveEnvironment(), []);
  const client = useMemo(() => new IdpSetupClient(env), [env]);

  const [loading, setLoading] = useState(true);
  const [fatalError, setFatalError] = useState<string>();
  const [context, setContext] = useState<SetupContext>();
  const [data, setData] = useState<WizardData>(emptyWizardData);
  const [stepIndex, setStepIndex] = useState(0);
  const [busy, setBusy] = useState(false);
  const [stepError, setStepError] = useState<string>();
  const [fieldErrors, setFieldErrors] = useState<FieldErrors>({});
  const [testUrl, setTestUrl] = useState<string>();
  const [testReauthUrl, setTestReauthUrl] = useState<string>();
  const [redirectUri, setRedirectUri] = useState<string>();
  const [registration, setRegistration] = useState<RegistrationDetails>();
  const [registrationAttempt, setRegistrationAttempt] = useState(0);
  const [metadataMode, setMetadataMode] = useState<"automatic" | "manual">("automatic");
  const [metadataSource, setMetadataSource] = useState<"url" | "document">("url");
  const [metadataUrl, setMetadataUrl] = useState("");
  const probeAttempt = useRef(0);
  const probeRetryAt = useRef(0);
  const authMethodExplicit = useRef(false);
  const activePopup = useRef<Window | null>(null);
  const [done, setDone] = useState(false);
  useSetupActivity(client, Boolean(context) && !loading && !fatalError && !done, setFatalError);
  const [draftView, setDraftView] = useState<DraftView>();
  const [correcting, setCorrecting] = useState(false);
  const [testStartupFailed, setTestStartupFailed] = useState(false);
  const [replaceCredential, setReplaceCredential] = useState(false);
  const [targetInspection, setTargetInspection] = useState<TargetInspection>();
  const [maintenanceData, setMaintenanceData] = useState<MaintenanceData>();
  const [needsDraftReload, setNeedsDraftReload] = useState(false);
  const errorSummary = useRef<HTMLDivElement>(null);
  const stageBody = useRef<HTMLDivElement>(null);
  const stage = done ? "complete" : stepIndex;
  const previousStage = useRef(stage);
  const attemptedStep = useRef<number>();
  const focusErrors = useRef(false);

  useEffect(() => {
    if (stage === previousStage.current) return;
    previousStage.current = stage;
    const heading = stageBody.current?.querySelector<HTMLElement>("h1, h2");
    if (heading) {
      heading.tabIndex = -1;
      heading.focus();
    }
  }, [stage]);

  useEffect(() => {
    if (stepError) errorSummary.current?.focus();
  }, [stepError]);

  useEffect(() => {
    if (focusErrors.current && hasErrors(fieldErrors)) errorSummary.current?.focus();
    focusErrors.current = false;
  }, [fieldErrors]);

  // Transient-identifier probe state: result of the first test login, the second (re-authenticated) login, and
  // which run (if any) is currently in flight.
  const [probe1, setProbe1] = useState<ProbeResult>();
  const [probe2, setProbe2] = useState<ProbeResult>();
  const [probing, setProbing] = useState<0 | 1 | 2>(0);
  const [probeError, setProbeError] = useState<string>();
  const [probeNoResponse, setProbeNoResponse] = useState(false);
  const [probeCooldown, setProbeCooldown] = useState<{ until: number; seconds: number }>();
  const retryAt = probeCooldown?.until;
  useEffect(() => {
    if (retryAt === undefined) return;
    const timer = window.setInterval(() => {
      const seconds = Math.ceil((retryAt - Date.now()) / 1000);
      setProbeCooldown(seconds > 0 ? { until: retryAt, seconds } : undefined);
    }, 1000);
    return () => window.clearInterval(timer);
  }, [retryAt]);
  const [probeClock, setProbeClock] = useState(() => Math.floor(Date.now() / 1000));

  // Optional links also need to offer retesting or explicit risk acceptance when proof expires.
  useEffect(() => {
    const result = probe2 ?? probe1;
    if (!result) return;
    const now = Math.floor(Date.now() / 1000);
    setProbeClock(now);
    const expiries = [result.recordedAt, ...(result.details ?? []).map(details => details.recordedAt)]
      .filter((at): at is number => at !== undefined && Number.isFinite(at)).map(at => at + 900).filter(at => at > now);
    if (!expiries.length) return;
    const timer = window.setTimeout(
      () => setProbeClock(Math.floor(Date.now() / 1000)),
      Math.max(0, Math.min(...expiries) * 1000 - Date.now()),
    );
    return () => window.clearTimeout(timer);
  }, [probe1, probe2, probeClock]);

  // When a test login completes, the server redirects the popup back here with ?probe=complete (and no ticket).
  const probeComplete = useMemo(
    () =>
      new URL(window.location.href).searchParams.get("probe") === "complete",
    [],
  );

  const identityErrors = (value: WizardData, replacement = replaceCredential): FieldErrors => {
    if (context?.purpose === "ROTATE_CREDENTIALS" && correcting && !replacement) return {};
    const errors = context?.purpose === "ROTATE_CREDENTIALS" ? validateRotationStep(value) : validateIdentityProviderStep(value);
    if (correcting && !replacement) {
      delete errors.clientSecret;
      delete errors.signingCertificate;
    }
    return errors;
  };

  // Once submitted, keep errors current without moving focus away from the edited control.
  const update = (patch: Partial<WizardData>) => {
    if ("clientAuthMethod" in patch) authMethodExplicit.current = true;
    if (patch.providerType && patch.providerType !== data.providerType) {
      authMethodExplicit.current = false; setMetadataUrl(""); setMetadataSource("url"); setMetadataMode("automatic");
    }
    const next = patch.providerType && patch.providerType !== data.providerType
      ? { ...emptyWizardData, clientAuthMethod: context?.allowedOidcAuthMethods?.[0] ?? emptyWizardData.clientAuthMethod, ...patch } : { ...data, ...patch };
    setData(next);
    if (attemptedStep.current === stepIndex) {
      setFieldErrors(stepIndex === IDP_STEP ? identityErrors(next) : stepIndex === MAPPING_STEP
        ? validateMappingStep(next, context?.mappingRules) : stepIndex === ACTIVATE_STEP && context
          ? validateActivateStep(next, context, probeSuccessful) : {});
    }
  };
  const clearCredentialInputs = () => {
    setData(current => ({ ...current, clientSecret: "", signingCertificate: "" }));
    setMaintenanceData(current => current ? { ...current, clientSecret: "" } : current);
  };

  useEffect(() => {
    if (probeComplete) return;
    let active = true;
    client
      .getContext()
      .then(async (ctx) => {
        if (!active) return;
        setContext(ctx);
        if (ctx.purpose === "PROVISION") {
          setDone(ctx.status === "ACTIVATED");
          setLoading(false);
          return;
        }
        let inspected: TargetInspection | undefined;
        if (ctx.purpose === "MAINTAIN") {
          try {
            inspected = await client.inspectTarget();
            if (!active) return;
            setTargetInspection(inspected);
            setMaintenanceData(emptyMaintenance(inspected));
            setData(current => ({ ...current, providerType: inspected!.providerType }));
          } catch (error) { if (active) setStepError(describeError(error)); }
        }
        const resolvedType =
          ((ctx.draftCreated ? ctx.draftProviderType : undefined) as ProviderType) ??
          (ctx.allowedProviderTypes?.[0] as ProviderType) ?? "saml";
        setData((current) => ({
          ...current,
          providerType: inspected?.providerType ?? resolvedType,
          mappers: policyMappersFor(resolvedType, ctx.mappingRules, ctx.defaultMappingTargets),
          clientAuthMethod: ctx.allowedOidcAuthMethods?.[0] ?? "client_secret_post",
        }));
        if (ctx.status === "ACTIVATED") {
          setDone(true);
          setLoading(false);
          return;
        }
        if (ctx.draftCreated) {
          if (ctx.allowDraftCorrections) {
            try {
              const view = await client.getDraft();
              if (!active) return;
              setDraftView(view);
              if (inspected && ctx.purpose === "MAINTAIN" && view.maintenance)
                setMaintenanceData(selectedMaintenance(inspected, view.maintenance, view.maintenanceClientSecretSelected));
              setData(current => ({ ...current, ...dataFromDraft(view),
                mappers: view.mappers ?? current.mappers }));
            } catch (error) { if (active) setStepError(describeError(error)); }
          }
          setTestUrl(ctx.testUrl);
          setTestReauthUrl(ctx.testReauthUrl);
          setRedirectUri(ctx.redirectUri);
          setStepIndex(TEST_STEP);
          try {
            const result = await client.getProbeResult();
            if (!active) return;
            if (result.available) {
              if (result.run === 2) setProbe2(result);
              else if (result.run === 1) setProbe1(result);
            }
          } catch {
            // A missing/expired result keeps strict activation blocked; the recipient can run new tests.
          }
        }
        if (!active) return;
        setLoading(false);
      })
      .catch((error: unknown) => {
        if (!active) return;
        setFatalError(describeError(error));
        setLoading(false);
      });
    return () => {
      active = false;
    };
  }, [client, probeComplete]);

  useEffect(() => {
    if (probeComplete) {
      const timer = window.setTimeout(() => window.close(), 1500);
      return () => window.clearTimeout(timer);
    }
  }, [probeComplete]);

  useEffect(() => {
    if (!context || done || stepIndex !== 1) return;
    let active = true;
    setRegistration(undefined); setStepError(undefined);
    client.getRegistration(data.providerType).then(value => { if (active) setRegistration(value); })
      .catch(error => { if (active) setStepError(describeError(error)); });
    return () => { active = false; };
  }, [client, context, data.providerType, done, stepIndex, registrationAttempt]);

  useEffect(() => () => { probeAttempt.current++; activePopup.current?.close(); }, []);

  // The popup window the test login was opened in: tell the user it is safe to return to the setup page. The
  // original window polls the probe-result endpoint and shows the verdict.
  if (probeComplete) {
    return (
      <AppFrame>
        <div className="sso-state">
        <Card isLarge className="sso-state-card">
          <CardBody>
            <Title headingLevel="h1" className="pf-v5-u-mb-lg">Returning to setup</Title>
            <Alert variant="info" isInline title="Sign-in response received">
              Return to the setup page for the verified result. This window will close automatically.
            </Alert>
          </CardBody>
        </Card>
        </div>
      </AppFrame>
    );
  }

  if (loading) {
    return (
      <AppFrame>
        <div className="sso-state" role="status">
          <div className="sso-loading"><Spinner size="lg" aria-label="Loading setup" /><p>Opening setup…</p></div>
        </div>
      </AppFrame>
    );
  }

  if (fatalError || !context) {
    return (
      <AppFrame>
        <div className="sso-state">
        <Card isLarge className="sso-state-card">
          <CardBody>
            <Title headingLevel="h1" className="pf-v5-u-mb-lg">Setup unavailable</Title>
            <Alert variant="danger" isInline title="Setup unavailable">
              {fatalError ?? "This setup link cannot be used."}
            </Alert>
          </CardBody>
        </Card>
        </div>
      </AppFrame>
    );
  }

  if (context.purpose === "PROVISION") {
    return (
      <AppFrame organization={context.organizationDisplayName} branding={context.branding} apiBase={env.apiBase}>
        <div className="sso-state">
          <Card isLarge className="sso-state-card">
            <CardBody>
              {context.organizationDisplayName && <div className="sso-eyebrow">{context.organizationDisplayName}</div>}
              <Title headingLevel="h1" className="pf-v5-u-mb-lg">Add provisioning</Title>
              <IntroText text={context.branding?.introduction} />
              {context.provisioningOffered && !context.provisioningEnabled && !context.provisioningWithdrawn &&
                <p>Turn on provisioning to sync users and groups from your directory to this connection.</p>}
              {context.provisioningOffered || context.provisioningEnabled || context.provisioningWithdrawn
                ? <ProvisioningPanel standalone provisioningEnabled={Boolean(context.provisioningEnabled)}
                    provisioningWithdrawn={context.provisioningWithdrawn} scopes={context.provisioningScopes ?? []}
                    onTurnOn={async () => {
                      const issued = await client.turnOnProvisioning();
                      setDone(true);
                      return issued;
                    }} />
                : <Alert variant="warning" isInline title="Provisioning is not available">
                    Ask the person who sent this link for a new one.</Alert>}
            </CardBody>
          </Card>
        </div>
      </AppFrame>
    );
  }

  const strictTesting = context.requireTwoSuccessfulTests === true;
  const latestProbe = probe2 ?? probe1;
  const probeExpired = latestProbe?.recordedAt !== undefined && probeClock - latestProbe.recordedAt >= 900;
  const restartTests = probeExpired || ["DIFFERENT_USER", "TRANSIENT_FORMAT", "TRANSIENT_CONFIRMED"].includes(latestProbe?.verdict ?? "") ||
    ["invalid_identifier", "required_claims_missing", "first_login_reauthentication_required", "second_login_reauthentication_required"].includes(latestProbe?.messageCode ?? "");
  const probeSuccessful = strictTesting
    ? isStrictProbeConfirmed(probe2, probeClock)
    : latestProbe?.available === true && latestProbe.recordedAt !== undefined && !probeExpired &&
      ["STABLE_CONFIRMED", "STABLE_LIKELY"].includes(latestProbe.verdict);
  const isRotation = context.purpose === "ROTATE_CREDENTIALS";
  const isMaintenance = context.purpose === "MAINTAIN";
  const activeSteps = isRotation || isMaintenance
    ? [IDP_STEP, TEST_STEP]
    : [1, IDP_STEP, MAPPING_STEP, TEST_STEP];
  const stepLabel = (index: number) => isMaintenance
    ? ({ [IDP_STEP]: "Changes", [TEST_STEP]: "Test and apply" } as Record<number, string>)[index] ?? STEP_LABELS[index]
    : STEP_LABELS[index];
  const organization = context.organizationScoped
    ? context.organizationDisplayName ?? "Organization-scoped connection"
    : "Realm-level connection";
  const errorFieldId = (field: string): string | undefined => {
    if (isMaintenance) {
      if (field.startsWith("mapper-")) {
        const rule = context.mappingRules?.find(item => item.target === field.slice(7));
        return rule ? `maintenance-mapper-${rule.id}${rule.sourceEditable ? "" : "-select"}` : undefined;
      }
      return ({ clientSecret: "maintenance-client-secret", certificates: "maintenance-certificates", displayName: "maintenance-display-name" } as Record<string, string>)[field] ??
        (["maintenance", "mappers", "endpoints"].includes(field) ? undefined : `maintenance-${field}`);
    }
    const rule = field.startsWith("rule-") ? context.mappingRules?.find(item => item.id === field.slice(5))
      : /^mapper-\d+$/.test(field) ? context.mappingRules?.find(item => item.target === data.mappers[Number(field.slice(7))]?.userAttribute) : undefined;
    if (rule) return `rule-${rule.id}${rule.sourceEditable ? "" : "-target"}`;
    return fieldId(field);
  };
  const changeCredentialSelection = (replacement: boolean) => {
    clearCredentialInputs(); setReplaceCredential(replacement);
    if (attemptedStep.current === stepIndex) {
      setFieldErrors(isMaintenance && maintenanceData && targetInspection
        ? validateMaintenance({ ...maintenanceData, clientSecret: "" }, targetInspection, context, correcting, replacement)
        : identityErrors({ ...data, clientSecret: "", signingCertificate: "" }, replacement));
    }
  };
  const stepProps = {
    env,
    registration, retryRegistration: () => setRegistrationAttempt(value => value + 1), metadataMode, metadataSource, metadataUrl,
    setMetadataMode: (mode: "automatic" | "manual") => { setMetadataMode(mode); setFieldErrors({}); update({ metadataXml: "", ...(mode === "automatic" ? { issuer: "", authorizationUrl: "", tokenUrl: "", userInfoUrl: "", jwksUrl: "", entityId: "", ssoUrl: "", signingCertificate: "" } : {}) }); },
    setMetadataSource, setMetadataUrl,
    context,
    data,
    update,
    errors: fieldErrors,
    probeSuccessful,
    correcting,
    replaceCredential,
    onReplaceCredentialChange: changeCredentialSelection,
  };

  const createDraftAndStartTest = async (
    payload: DraftRequest,
  ) => {
    setBusy(true);
    try {
      const draft = await client.createDraft(payload);
      clearCredentialInputs();
      if (context?.allowDraftCorrections) {
        try { setDraftView(await client.getDraft()); } catch { /* draft creation still succeeded */ }
      }
      setRedirectUri(draft.redirectUri);
      setFieldErrors({});
      setStepIndex(TEST_STEP);
      await startSavedTest();
    } catch (error: unknown) {
      setStepError(describeError(error));
    } finally {
      setBusy(false);
    }
  };

  const startSavedTest = async () => {
    setBusy(true);
    setStepError(undefined);
    try {
      const started = await client.startTest();
      if (!started.testUrl) throw new Error("Missing first sign-in URL");
      setTestUrl(started.testUrl);
      setTestReauthUrl(started.testReauthUrl);
      setTestStartupFailed(false);
    } catch (error) {
      setTestStartupFailed(true);
      setStepError(`Your draft changes were saved. ${describeError(error)} Retry test startup to continue.`);
    } finally {
      setBusy(false);
    }
  };

  const saveCorrection = async () => {
    if (!draftView) return;
    const credentialReplacement = replaceCredential;
    setBusy(true);
    try {
      const payload = isMaintenance && maintenanceData && targetInspection
        ? buildMaintenancePayload(targetInspection.providerType, maintenanceData, true, credentialReplacement)
        : correctionPayload(data, credentialReplacement, isRotation, Boolean(draftView.mappers));
      const revised = await client.correctDraft(draftView.draftRevision, credentialReplacement ? "REPLACE" : "KEEP", payload);
      clearCredentialInputs();
      if (isMaintenance && targetInspection && revised.maintenance)
        setMaintenanceData(selectedMaintenance(targetInspection, revised.maintenance, revised.maintenanceClientSecretSelected));
      setDraftView(revised);
      setCorrecting(false);
      setReplaceCredential(false);
      setNeedsDraftReload(false);
      setFieldErrors({});
      setProbe1(undefined);
      setProbe2(undefined);
      setTestUrl(undefined);
      setTestReauthUrl(undefined);
      setStepIndex(TEST_STEP);
      await startSavedTest();
    } catch (error) {
      if (error instanceof SetupApiError && [409, 412].includes(error.status)) setNeedsDraftReload(true);
      setStepError(`${describeError(error)}${error instanceof SetupApiError && [409, 412].includes(error.status) ? " Reload the draft before editing again." : ""}`);
    } finally { setBusy(false); }
  };

  const reloadDraft = async () => {
    setBusy(true);
    try {
      const refreshedTarget = isMaintenance ? await client.inspectTarget() : targetInspection;
      const view = await client.getDraft(); setDraftView(view);
      if (isMaintenance && refreshedTarget) setTargetInspection(refreshedTarget);
      setData(current => ({ ...current, ...dataFromDraft(view), mappers: view.mappers ?? current.mappers }));
      if (isMaintenance && refreshedTarget && view.maintenance)
        setMaintenanceData(selectedMaintenance(refreshedTarget, view.maintenance, view.maintenanceClientSecretSelected));
      setReplaceCredential(false); setNeedsDraftReload(false); setStepError(undefined);
    } catch (error) { setStepError(describeError(error)); }
    finally { setBusy(false); }
  };

  const restoreDraftInputs = () => {
    if (!draftView) return;
    setData(current => ({ ...current, ...dataFromDraft(draftView), mappers: draftView.mappers ?? current.mappers }));
    if (isMaintenance && targetInspection && draftView.maintenance)
      setMaintenanceData(selectedMaintenance(targetInspection, draftView.maintenance, draftView.maintenanceClientSecretSelected));
    clearCredentialInputs(); setReplaceCredential(false);
  };
  const editDraft = (targetStep: number) => {
    if (!draftView || !context.allowDraftCorrections) return;
    restoreDraftInputs(); setCorrecting(true); setStepIndex(targetStep);
    setFieldErrors({}); attemptedStep.current = undefined; setStepError(undefined);
    setProbe1(undefined); setProbe2(undefined); setTestUrl(undefined); setTestReauthUrl(undefined);
  };
  const cancelEditing = async () => {
    restoreDraftInputs(); setCorrecting(false); setFieldErrors({}); attemptedStep.current = undefined;
    setStepError(undefined); setStepIndex(TEST_STEP); setBusy(true);
    try {
      const [fresh, result] = await Promise.all([client.getContext(), client.getProbeResult().catch(() => undefined)]);
      setContext(fresh); setTestUrl(fresh.testUrl); setTestReauthUrl(fresh.testReauthUrl);
      if (result?.available) {
        if (result.run === 2) setProbe2(result);
        else if (result.run === 1) setProbe1(result);
      }
    } catch (error) { setStepError(describeError(error)); }
    finally { setBusy(false); }
  };
  const goBack = () => {
    setFieldErrors({}); attemptedStep.current = undefined; setStepError(undefined);
    if (stepIndex === TEST_STEP) editDraft(isRotation || isMaintenance ? IDP_STEP : MAPPING_STEP);
    else setStepIndex(index => (isRotation || isMaintenance) && index === IDP_STEP ? 0 : Math.max(0, index - 1));
  };

  const goNext = async () => {
    attemptedStep.current = stepIndex;
    setStepError(undefined);
    if (stepIndex === TEST_STEP && strictTesting && (!probeSuccessful || probing !== 0)) {
      setStepError("Complete both required sign-in tests before continuing.");
      return;
    }
    if (stepIndex === TEST_STEP && context?.requiredClaimsPassed === false) {
      setStepError("A required mapping is missing or ambiguous. Check the mapping diagnostics and correct the draft.");
      return;
    }
    if (stepIndex === IDP_STEP) {
      if (isMaintenance) {
        if (!targetInspection || !maintenanceData || targetInspection.drift || !targetInspection.enabled) {
          setStepError("The target connection is unavailable or changed. Ask for a new maintenance link."); return;
        }
        const errors = validateMaintenance(maintenanceData, targetInspection, context, correcting, replaceCredential);
        if (hasErrors(errors)) { focusErrors.current = true; setFieldErrors(errors); return; }
        if (correcting) await saveCorrection();
        else await createDraftAndStartTest(buildMaintenancePayload(targetInspection.providerType, maintenanceData));
        return;
      }
      let configured = data;
      if (!isRotation && !correcting && metadataMode === "automatic" && metadataSource === "url") {
        if (!metadataUrl.trim()) { focusErrors.current = true; setFieldErrors({ metadataUrl: "Enter the provider’s HTTPS metadata URL." }); return; }
        setBusy(true);
        try {
          const imported = await client.importMetadata(data.providerType, metadataUrl.trim());
          configured = { ...data, metadataXml: imported.document };
          setData(configured);
        } catch (error) { setStepError(describeError(error)); return; }
        finally { setBusy(false); }
      }
      if (!isRotation && !correcting && metadataMode === "automatic" && !configured.metadataXml.trim()) {
        focusErrors.current = true; setFieldErrors({ metadataXml: "Upload or paste your provider metadata document." }); return;
      }
      let authError: string | undefined;
      if (!isRotation && configured.providerType === "oidc" && configured.metadataXml.trim()) {
        try {
          const methods: unknown = JSON.parse(configured.metadataXml).token_endpoint_auth_methods_supported;
          if (Array.isArray(methods) && !methods.includes(configured.clientAuthMethod)) {
            const allowed = context.allowedOidcAuthMethods?.length ? context.allowedOidcAuthMethods : ["client_secret_post", "client_secret_basic"] as const;
            const compatible = allowed.find(method => methods.includes(method));
            if (!authMethodExplicit.current && compatible) {
              configured = { ...configured, clientAuthMethod: compatible };
              setData(configured);
            } else authError = "The provider does not advertise this client authentication method. Choose a supported method allowed by your invitation in Advanced.";
          }
        } catch { /* Document validation reports malformed JSON. */ }
      }
      const errors = identityErrors(configured);
      if (authError) errors.clientAuthMethod = authError;
      if (hasErrors(errors)) {
        focusErrors.current = true;
        setFieldErrors(errors);
        return;
      }
      if (isRotation && correcting) { await saveCorrection(); return; }
      if (isRotation) {
        await createDraftAndStartTest(
          buildRotationPayload(data.providerType, data),
        );
        return;
      }
    }
    // Leaving the mapping step creates the draft connection.
    if (stepIndex === MAPPING_STEP) {
      const errors = validateMappingStep(data, context.mappingRules);
      if (hasErrors(errors)) {
        focusErrors.current = true;
        setFieldErrors(errors);
        return;
      }
      if (correcting && draftView) await saveCorrection();
      else await createDraftAndStartTest(buildCreatePayload(data));
      return;
    }
    if ((isRotation || isMaintenance) && stepIndex === 0) {
      setFieldErrors({});
      setStepIndex(IDP_STEP);
      return;
    }
    setFieldErrors({});
    setStepIndex((index) => Math.min(index + 1, STEP_LABELS.length - 1));
  };

  const activate = async () => {
    attemptedStep.current = stepIndex;
    setStepError(undefined);
    const errors = validateActivateStep(data, context, probeSuccessful);
    if (context.requiredClaimsPassed === false) errors.requiredClaims = "A required mapping did not pass the sign-in check.";
    if (hasErrors(errors)) {
      focusErrors.current = true;
      setFieldErrors(errors);
      return;
    }
    setBusy(true);
    try {
      // Login-page visibility belongs to the link's issuer; activation only acknowledges the test risk.
      const payload: ActivationRequest = { acceptUntestedRisk: strictTesting ? false : data.acceptUntestedRisk };
      await client.activate(payload);
      setContext(current => current ? { ...current, status: "ACTIVATED" } : current);
      setDone(true);
    } catch (error: unknown) {
      if (strictTesting && error instanceof SetupApiError &&
        error.status === 409 && error.code === "two_successful_tests_required") {
        setProbe1(undefined);
        setProbe2(undefined);
        setStepError(`${describeError(error)} Go back to Test and run both sign-ins again.`);
      } else if (!strictTesting && error instanceof SetupApiError && error.status === 409 &&
        error.code === "untested_risk_acknowledgement_required") {
        setProbe1(undefined);
        setProbe2(undefined);
        setData((current) => ({ ...current, acceptUntestedRisk: false }));
        setStepError(`${describeError(error)} Go back to Test to run fresh sign-ins, or accept the activation risk below.`);
      } else {
        setStepError(describeError(error));
      }
    } finally {
      setBusy(false);
    }
  };

  // Ignore an unchanged callback; an expired first proof can make a second attempt start a fresh pair.
  const pollProbe = async (
    expectedRun: 1 | 2,
    attemptId: number,
    popup: Window,
    previous?: ProbeResult,
  ): Promise<ProbeResult | "cancelled" | "unavailable" | undefined> => {
    for (let attempt = 1; attempt <= PROBE_POLL_LIMIT; attempt++) {
      const nextRead = Math.max(Date.now() + PROBE_POLL_INTERVAL_MS, probeRetryAt.current);
      // Short waits also release a cancelled attempt promptly during a long service outage.
      do {
        await new Promise(resolve => setTimeout(resolve, Math.min(PROBE_POLL_INTERVAL_MS, nextRead - Date.now())));
        if (probeAttempt.current !== attemptId) return undefined;
      } while (Date.now() < nextRead);
      let result: ProbeResult;
      try {
        result = await client.getProbeResult();
      } catch (error) {
        if (probeAttempt.current !== attemptId) return undefined;
        if (error instanceof SetupApiError) {
          if (error.status !== 408 && error.status < 500) throw error;
          if (error.status === 503 && error.retryAfterSeconds !== undefined)
            probeRetryAt.current = Date.now() + error.retryAfterSeconds * 1000;
        }
        if (attempt === PROBE_POLL_LIMIT) return "unavailable";
        continue;
      }
      if (probeAttempt.current !== attemptId) return undefined;
      if (result.available && (result.run === expectedRun || (expectedRun === 2 && result.run === 1)) &&
        (previous?.run !== result.run || previous.recordedAt === undefined ||
          (result.recordedAt ?? 0) > previous.recordedAt)) {
        return result;
      }
      if (popup.closed) return "cancelled";
    }
    return undefined;
  };

  // Opens a test login in a popup and waits for its server-side verdict. The login never creates a user.
  const runProbe = async (run: 1 | 2) => {
    if (probeCooldown) return;
    let url = testReauthUrl;
    if (run === 2 && !url) return;
    // Reserve the tab during the click gesture, before awaiting the first-test reset.
    const popup = window.open("about:blank", "_blank");
    if (!popup) {
      setProbeNoResponse(true);
      setProbeError("Allow popups for this setup page, then run the sign-in test again.");
      return;
    }
    popup.opener = null;
    activePopup.current = popup;
    const attemptId = ++probeAttempt.current;
    const previous = probe2 ?? probe1;
    setProbeError(undefined);
    setProbeNoResponse(false);
    setStepError(undefined);
    if (run === 1) setProbe1(undefined);
    setProbe2(undefined);
    setProbing(run);
    try {
      if (run === 1) {
        const started = await client.startTest();
        if (probeAttempt.current !== attemptId) return;
        url = started.testUrl;
        setTestUrl(url);
        setTestReauthUrl(started.testReauthUrl);
      }
      if (probeAttempt.current !== attemptId) return;
      if (!url) throw new Error("Missing sign-in URL");
      popup.location.replace(url);
      const result = await pollProbe(run, attemptId, popup, run === 1 ? undefined : previous);
      if (probeAttempt.current !== attemptId) return;
      if (result === "cancelled" || result === "unavailable") {
        popup.close();
        setProbeNoResponse(result === "cancelled");
        setProbeError(result === "cancelled" ? PROBE_CANCELLED_MESSAGE
          : "We could not check the sign-in result. Check your connection and run the test again.");
        return;
      }
      if (!result) {
        setProbeNoResponse(true);
        setProbeError(
          "We didn't detect a completed test login. Finish signing in (and close the popup), then try again.",
        );
      } else if (result.run === 1) {
        setProbe1(result);
        setProbe2(undefined);
        if (run === 2) {
          setProbeError("This sign-in started a fresh check. Run the second test again to confirm the identifier.");
        }
      } else {
        setProbe2(result);
      }
      const refreshed = await client.getContext();
      if (probeAttempt.current === attemptId) setContext(refreshed);
    } catch (error: unknown) {
      if (probeAttempt.current !== attemptId) return;
      popup.close();
      setProbeNoResponse(false);
      if (error instanceof SetupApiError && (error.status === 404 || error.status === 410)) {
        setFatalError(describeError(error));
      } else if (error instanceof SetupApiError && error.status === 429 && error.retryAfterSeconds !== undefined) {
        const seconds = error.retryAfterSeconds;
        if (seconds > 0) setProbeCooldown({ until: Date.now() + seconds * 1000, seconds });
        setProbeError(rateLimitMessage(0));
      } else {
        setProbeError(describeError(error));
      }
    } finally {
      if (probeAttempt.current === attemptId) { setProbing(0); activePopup.current = null; }
    }
  };

  const renderStep = () => {
    switch (stepIndex) {
      case 0:
        return <WelcomeStep {...stepProps} />;
      case 1:
        return <ServiceProviderDetailsStep {...stepProps} />;
      case 2:
        return isMaintenance ? targetInspection && maintenanceData
          ? <MaintenanceStep context={context} target={targetInspection} data={maintenanceData}
              update={patch => {
                const next = { ...maintenanceData, ...patch };
                setMaintenanceData(next);
                if (attemptedStep.current === stepIndex) setFieldErrors(validateMaintenance(next, targetInspection, context, correcting, replaceCredential));
              }}
              correcting={correcting} replaceCredential={replaceCredential} errors={fieldErrors} />
          : <Alert variant="warning" isInline title="Connection details unavailable">Reload this setup link to try again.</Alert>
          : <fieldset className="sso-config-lock" aria-label="Connection configuration" disabled={busy} aria-busy={busy}><MetadataStep {...stepProps} /></fieldset>;
      case 3:
        return <fieldset className="sso-config-lock" aria-label="Claim mapping" disabled={busy} aria-busy={busy}><MappersStep {...stepProps} /></fieldset>;
      case TEST_STEP:
        return (
          <div className="sso-test-form">
            <div className="sso-test-status" role="status" aria-live="polite" aria-atomic="true">
              {probing !== 0 ? `Waiting for sign-in test ${probing} to complete…` : latestProbe ? verdictTitle(latestProbe) : ""}
            </div>
            <div className="sso-test-heading">
              <Title headingLevel="h2" size="lg">
                {isRotation ? "Test the replacement credential" : isMaintenance ? "Test the connection updates" : "Test the connection"}
                <ContextHelp label="saved test connection">A draft is the saved test version. It stays inactive until you activate it. Saving changes clears earlier test results. When updating a connection, the current version stays live until you apply the tested changes.</ContextHelp>
              </Title>
              {context.allowDraftCorrections && draftView && <Button variant="secondary" isDisabled={busy || probing !== 0} onClick={() => editDraft(IDP_STEP)}>Edit draft settings</Button>}
            </div>
            {testStartupFailed && (
              <Button variant="secondary" isDisabled={busy} onClick={() => void startSavedTest()}>
                Retry test startup
              </Button>
            )}
            {context.requiredClaimDiagnostics && <div aria-label="Required mapping checks">
              <h3>Mapping checks</h3>{context.requiredClaimDiagnostics.map(diagnostic =>
                <p key={diagnostic.id}>{diagnostic.label}: {diagnostic.present ? "Present" : diagnostic.code === "ambiguous" ? "Multiple matches" : "Missing or empty"}{diagnostic.required ? " (required)" : ""}</p>)}</div>}
            <p className="pf-v5-u-mb-md">
              {isRotation || isMaintenance
                ? "Test sign-in with a hidden copy. Your live connection stays unchanged until you apply the update."
                : "Test the connection before activation. It stays hidden until you activate it."}
              {" "}Tests do not create or link accounts. <ContextHelp label="sign-in tests">Tests compare the user ID returned by your provider. Use the same identity-provider account for both sign-ins.</ContextHelp>
            </p>
            {strictTesting && (
              <Alert variant="info" isInline title="Two successful sign-in tests required">
                Use the same identity-provider account for both sign-ins. Both must return the same user ID.
                Confirmation expires after 15 minutes; activation requires fresh tests.
              </Alert>
            )}
            {probeExpired && (
              <Alert variant="warning" isInline title="Sign-in confirmation expired">
                {strictTesting ? "Run both sign-in tests again to get a fresh confirmation before activation."
                  : "Run fresh sign-in tests, or continue and explicitly accept the risk of activating without a fresh successful test."}
              </Alert>
            )}
            {redirectUri && <BrokerDetails providerType={data.providerType} redirectUri={redirectUri} updating={isRotation || isMaintenance} />}

            <FormGroup className={`sso-probe-card${probing === 1 || (!probe1 && !probe2) || restartTests ? " sso-probe-card-active" : ""}`} label="Step 1: Sign In Once" fieldId="probe-1">
              <p className="pf-v5-u-mb-sm">
                Sign in with an account in your identity provider.
              </p>
              <Button
                variant={(!probe1 && !probe2) || restartTests ? "primary" : "secondary"}
                onClick={() => runProbe(1)}
                isLoading={probing === 1}
                isDisabled={busy || probing !== 0 || Boolean(probeCooldown) || testStartupFailed || !(testUrl || context.startTestUrl)}
                data-testid="run-probe-1"
              >
                {probe1 || probe2 ? "Sign in again (restart check)" : "Run test login"}
              </Button>
              {probe1 && (
                <div className="pf-v5-u-mt-md" data-testid="probe-1-result">
                  <Alert
                    variant={verdictVariant(probe1)}
                    isInline
                    title={verdictTitle(probe1)}
                  >
                    {probe2?.verdict === "STABLE_CONFIRMED" && ["second_login_required", "oidc_stable_likely"].includes(probe1.messageCode ?? "")
                      ? "This response was compared with your second sign-in below." : verdictMessage(probe1.messageCode)}
                  </Alert>
                </div>
              )}
              {(probe1 || latestProbe?.details?.some(details => details.run === 1)) &&
                <TestDetails details={latestProbe?.details?.find(details => details.run === 1)} now={probeClock} />}
            </FormGroup>

            {(probe1 || probe2 || probing === 2) && probe1?.verdict !== "TRANSIENT_FORMAT" && (
              <FormGroup
                className={`sso-probe-card${!probe2 && !restartTests ? " sso-probe-card-active" : ""}`}
                label="Step 2: Confirm With a Second Sign-In"
                fieldId="probe-2"
              >
                <p className="pf-v5-u-mb-sm">
                  Sign in again with <strong>the same identity-provider account</strong> to compare user IDs.
                </p>
                {!probe2 && <Button
                  variant={restartTests ? "secondary" : "primary"}
                  onClick={() => runProbe(2)}
                  isLoading={probing === 2}
                  isDisabled={probing !== 0 || Boolean(probeCooldown) || !testReauthUrl}
                  data-testid="run-probe-2"
                >
                  Run second test login
                </Button>}
                {probe2 && (
                  <div className="pf-v5-u-mt-md" data-testid="probe-2-result">
                    <Alert
                      variant={verdictVariant(probe2)}
                      isInline
                      title={verdictTitle(probe2)}
                    >
                      {verdictMessage(probe2.messageCode)}
                    </Alert>
                  </div>
                )}
                {probe2 && <TestDetails details={latestProbe?.details?.find(details => details.run === 2)} now={probeClock} />}
              </FormGroup>
            )}

            {probing !== 0 && <Button variant="link" data-testid="cancel-probe" onClick={() => {
              probeAttempt.current++; activePopup.current?.close(); activePopup.current = null;
              setProbing(0); setProbeNoResponse(true); setProbeError(PROBE_CANCELLED_MESSAGE);
            }}>Cancel sign-in test</Button>}
            {context.requiredClaimsPassed === false && <Alert variant="danger" isInline title="Required claims did not pass">Send every required claim with exactly one nonempty value, then edit the draft mappings if needed and restart the tests.</Alert>}
            {probeError && (
              <Alert variant="warning" isInline title={probeCooldown ? rateLimitMessage(probeCooldown.seconds) : probeError}>
                {probeNoResponse && <TestDetails now={probeClock} noResponse />}
              </Alert>
            )}

            <ActivateStep {...stepProps} />
          </div>
        );
      default:
        return null;
    }
  };

  if (done) {
    const returnUrl = context.completion?.returnUrl ? safeActionUrl(context.completion.returnUrl) : undefined;
    const supportUrl = context.completion?.supportUrl ? safeActionUrl(context.completion.supportUrl) : undefined;
    return (
      <AppFrame organization={organization} branding={context.branding} apiBase={env.apiBase}>
        <div className="sso-state" ref={stageBody}>
        <Card isLarge className="sso-state-card">
          <CardBody>
            <div className="sso-eyebrow">{organization}</div>
            <Title headingLevel="h1" className="pf-v5-u-mb-lg">{isRotation ? "Your credential is current." : isMaintenance ? "Your connection is updated." : "Your connection is active."}</Title>
            <Alert
              variant="success"
              isInline
              title={
              isRotation
                  ? "Credentials rotated"
                  : isMaintenance ? "Connection updated" : "Single sign-on activated"
              }
            >
              {isRotation
                ? "The replacement credential is active. Other connection settings stay the same."
                : isMaintenance ? "The tested changes are active." : "Single sign-on is ready."}
            </Alert>
            <p>Next, try signing in to your application.<ContextHelp label="application sign-in">Test sign-ins do not create accounts. Application sign-in and account reuse follow Keycloak and application policies.</ContextHelp></p>
            {(returnUrl || supportUrl) && (
              <nav aria-label="After-setup links" className="sso-actions sso-top">
                {returnUrl && <Button component="a" variant="primary" href={returnUrl}>Return to your application</Button>}
                {supportUrl && <Button component="a" variant="secondary" href={supportUrl}>Get support</Button>}
              </nav>
            )}
            {!isRotation && !isMaintenance && (context.provisioningOffered || context.provisioningEnabled || context.provisioningWithdrawn) && (
              <ProvisioningPanel provisioningEnabled={Boolean(context.provisioningEnabled)}
                provisioningWithdrawn={context.provisioningWithdrawn} scopes={context.provisioningScopes ?? []}
                onTurnOn={() => client.turnOnProvisioning()} />
            )}
          </CardBody>
        </Card>
        </div>
      </AppFrame>
    );
  }

  return (
    <AppFrame organization={organization} branding={context.branding} apiBase={env.apiBase}>
      <div className="sso-page-heading">
        <div>
          <div className="sso-eyebrow">{isRotation ? "Credential rotation" : isMaintenance ? "Connection update" : "Single sign-on setup"}</div>
          <Title headingLevel="h1">{context.branding?.welcomeHeading || (isRotation ? "Update your credential" : isMaintenance ? "Update your connection" : "Set up single sign-on")}</Title>
          <p className="sso-welcome-message">{context.branding?.welcomeText || (isRotation
            ? "Replace, test, then activate."
            : isMaintenance ? "Choose changes, test, then apply."
            : context.organizationScoped
              ? `Connect ${organization} to your identity provider.`
              : "Connect your identity provider.")}</p>
        </div>
        <span className="sso-scope">{context.shared ? "Shared connection" : context.organizationScoped ? "Organization scoped" : "Realm scoped"}</span>
      </div>
      <div className="sso-wizard-layout">
        <nav className="sso-wizard-nav" aria-label={isRotation ? "Rotation progress" : isMaintenance ? "Update progress" : "Setup progress"}>
                <ProgressStepper aria-label="Setup progress">
                  {activeSteps.map((index, position) => (
                    <ProgressStep
                      key={stepLabel(index)}
                      id={`step-${index}`}
                      titleId={`step-${index}-title`}
                      aria-label={`Step ${position + 1}: ${stepLabel(index)}${index === stepIndex ? ", current step" : ""}`}
                      isCurrent={index === stepIndex}
                      variant={index === stepIndex ? "info" : "pending"}
                      icon={<span aria-hidden="true">{position + 1}</span>}
                    >
                      {stepLabel(index)}
                    </ProgressStep>
                  ))}
                </ProgressStepper>
        </nav>
        <Card isLarge>
          <CardBody>
            <div className="sso-stage-kicker" aria-live="polite">{activeSteps.includes(stepIndex)
              ? `Step ${activeSteps.indexOf(stepIndex) + 1} of ${activeSteps.length} · ${stepLabel(stepIndex)}`
              : stepLabel(stepIndex)}</div>
            <Stack hasGutter className={stepIndex === TEST_STEP ? "sso-test-stage" : undefined}>
              {(stepError || hasErrors(fieldErrors)) && (
                <StackItem>
                  <div className="sso-error-summary" ref={errorSummary} tabIndex={-1} role="alert" aria-atomic="true" aria-labelledby="error-summary-title">
                    <Alert variant="danger" isInline title={stepError ?? "Check the highlighted fields"} id="error-summary-title">
                      {hasErrors(fieldErrors) && <ul>{Object.entries(fieldErrors).map(([field, message]) => {
                        const id = errorFieldId(field);
                        return <li key={field}>{id ? <a href={`#${id}`} onClick={(event) => {
                          event.preventDefault();
                          const target = document.getElementById(id);
                          (target?.matches("input, select, textarea, button") ? target : target?.querySelector<HTMLElement>("input, select, textarea, button"))?.focus();
                        }}>{message}</a> : message}</li>;
                      })}</ul>}
                    </Alert>
                  </div>
                </StackItem>
              )}
              {needsDraftReload && <StackItem><Button variant="secondary" isDisabled={busy} onClick={() => void reloadDraft()}>
                Reload current draft</Button></StackItem>}
              <StackItem isFilled><div className="sso-stage-body" ref={stageBody}>{renderStep()}</div></StackItem>
              {correcting && stepIndex === IDP_STEP && (isRotation || isMaintenance || data.providerType !== "oidc") && <StackItem><label><input type="checkbox" checked={replaceCredential}
                onChange={event => changeCredentialSelection(event.target.checked)} /> {isMaintenance ? "Replace the saved credential or certificate selection" : "Replace the existing credential"}</label>
                <p>Leave unchecked to keep the saved credential. Stored credentials are never shown.</p></StackItem>}
              <StackItem className="sso-wizard-actions">
                <ActionGroup>
                  <Button
                    variant="secondary"
                    data-testid="back"
                    isDisabled={busy || probing !== 0 || stepIndex === 0 || (stepIndex === TEST_STEP && (!context.allowDraftCorrections || !draftView))}
                    onClick={goBack}
                  >
                    Back
                  </Button>
                  {correcting && <Button variant="link" isDisabled={busy} onClick={() => void cancelEditing()}>Cancel editing</Button>}
                  {stepIndex === ACTIVATE_STEP ? (
                    <Button
                      variant="primary"
                      onClick={activate}
                      isLoading={busy}
                      isDisabled={busy || probing !== 0 || context.requiredClaimsPassed === false ||
                        ((strictTesting || isRotation || isMaintenance) && !probeSuccessful)}
                      data-testid="activate"
                    >
                      {isRotation ? "Activate replacement" : isMaintenance ? "Apply tested changes" : "Activate connection"}
                    </Button>
                  ) : (
                    <Button
                      variant="primary"
                      onClick={goNext}
                      isLoading={busy}
                      isDisabled={busy || (stepIndex === 1 && !registration) || (stepIndex === TEST_STEP && (context.requiredClaimsPassed === false ||
                        (strictTesting && (!probeSuccessful || probing !== 0))))}
                      data-testid="next"
                    >
                      {(isRotation || isMaintenance) && stepIndex === IDP_STEP
                        ? correcting ? "Save draft changes" : isMaintenance ? "Test selected changes" : "Save replacement credential"
                        : stepIndex === MAPPING_STEP
                          ? correcting ? "Save draft changes" : "Create connection"
                          : "Next"}
                    </Button>
                  )}
                </ActionGroup>
              </StackItem>
            </Stack>
          </CardBody>
        </Card>
      </div>
    </AppFrame>
  );
};

function fieldId(field: string): string | undefined {
  const fields: Record<string, string> = {
    metadataUrl: "metadata-url", metadataXml: "metadata-xml", signingCertificate: "signing-certificate", authorizationUrl: "authorization-url",
    clientAuthMethod: "client-auth-method", tokenUrl: "token-url", clientId: "client-id", clientSecret: "client-secret", userInfoUrl: "userinfo-url",
    jwksUrl: "jwks-url", issuer: "issuer", entityId: "entity-id", ssoUrl: "sso-url", sloUrl: "slo-url",
    principalAttribute: "principal-attribute", nameIdPolicyFormat: "nameid-format",
    acceptUntestedRisk: "accept-untested-risk",
  };
  return field.startsWith("mapper-") ? `${field}-attribute` : fields[field];
}

function verdictVariant(
  result: ProbeResult,
): "success" | "info" | "warning" | "danger" {
  if (result.messageCode === "second_login_required") return "info";
  switch (result.verdict) {
    case "STABLE_CONFIRMED":
      return "success";
    case "STABLE_LIKELY":
      return "info";
    case "SUSPECT":
    case "DIFFERENT_USER":
      return "warning";
    case "TRANSIENT_FORMAT":
    case "TRANSIENT_CONFIRMED":
      return "danger";
    default:
      return "info";
  }
}

function verdictTitle(result: ProbeResult): string {
  if (result.messageCode === "second_login_required") return "First sign-in received";
  switch (result.verdict) {
    case "STABLE_CONFIRMED":
      return "Stable identifier confirmed";
    case "STABLE_LIKELY":
      return "Identifier looks stable";
    case "SUSPECT":
      return "Couldn't confirm from a single login";
    case "DIFFERENT_USER":
      return "The two logins look like different users";
    case "TRANSIENT_FORMAT":
      return "Transient identifier detected";
    case "TRANSIENT_CONFIRMED":
      return "Transient identifier confirmed";
    default:
      return "Test result";
  }
}

function verdictMessage(code?: string): string {
  switch (code) {
    case "required_claims_missing":
      return "A required profile claim is missing, empty or has multiple values. Review the mapping checks, send every required claim with one value, then restart both sign-ins.";
    case "invalid_identifier":
      return "The user ID is missing, empty or has multiple values. Check the identity source and send one stable ID, then restart both sign-ins.";
    case "transient_format":
      return "This NameID changes between sign-ins. Choose a persistent NameID or stable SAML identity attribute before activation.";
    case "oidc_stable_likely":
      return "The user ID looks stable. Sign in again with the same account to confirm.";
    case "second_login_required":
      return "Sign in again with the same identity-provider account to compare user IDs.";
    case "second_login_reauthentication_required":
      return "The second sign-in needs fresh authentication. Restart both tests with the same identity-provider account.";
    case "first_login_reauthentication_required":
      return "The first sign-in needs fresh authentication. Restart both tests with the same identity-provider account.";
    case "different_user":
      return "The sign-ins appear to use different accounts. Retry both with the same identity-provider account.";
    case "stable_confirmed":
      return "Both sign-ins returned the same identifier.";
    case "transient_confirmed":
      return "The identifier changed between sign-ins. Configure a persistent identifier before activation.";
    default:
      return "The test completed.";
  }
}

function describeError(error: unknown): string {
  if (error instanceof SetupApiError) {
    if (error.status === 410) {
      return "This setup link has expired or been revoked. Ask the person who sent it for a new link.";
    }
    return `${error.message}${error.correlationId ? ` Support code: ${error.correlationId}.` : ""}`;
  }
  return "Something went wrong. Please try again.";
}

function dataFromDraft(view: DraftView): Partial<WizardData> {
  const config = view.configuration ?? {};
  return { providerType: view.providerType,
    issuer: config.issuer ?? "", authorizationUrl: config.authorizationUrl ?? "",
    tokenUrl: config.tokenUrl ?? "", userInfoUrl: config.userInfoUrl ?? "", jwksUrl: config.jwksUrl ?? "",
    clientId: config.clientId ?? "", clientAuthMethod: (config.clientAuthMethod as WizardData["clientAuthMethod"]) ?? "client_secret_post",
    jwtAudience: (config.jwtAudience as WizardData["jwtAudience"]) ?? "TOKEN_ENDPOINT",
    clientSecret: "", signingCertificate: "", metadataXml: "",
    entityId: config.idpEntityId ?? "", ssoUrl: config.singleSignOnServiceUrl ?? "",
    sloUrl: config.singleLogoutServiceUrl ?? "",
    principalType: (config.principalType as WizardData["principalType"]) ?? "SUBJECT",
    principalAttribute: config.principalAttribute ?? "", nameIdPolicyFormat: config.nameIDPolicyFormat ?? "",
    signAuthnRequests: config.wantAuthnRequestsSigned === "true",
    requestSigningRequired: config.authnRequestSigningRequired === "true",
    requestBinding: config.postBindingAuthnRequest === undefined ? undefined : config.postBindingAuthnRequest === "true" ? "HTTP_POST" : "HTTP_REDIRECT",
  };
}

function correctionPayload(data: WizardData, replace: boolean, rotation: boolean,
  mapperReadback: boolean): DraftRequest {
  if (rotation) return replace ? buildRotationPayload(data.providerType, data) : { providerType: data.providerType };
  const payload = buildCreatePayload(data);
  if (!mapperReadback) delete payload.mappers;
  if (!replace) {
    if (payload.oidc) delete payload.oidc.clientSecret;
    if (payload.saml) {
      delete payload.saml.signingCertificates;
      delete payload.saml.metadataXml;
    }
  }
  return payload;
}

function safeActionUrl(value: string): string | undefined {
  try { const url = new URL(value, window.location.href); return url.protocol === "https:" ? url.href : undefined; }
  catch { return undefined; }
}
