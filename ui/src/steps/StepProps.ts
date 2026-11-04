import type { SetupContext } from "../api";
import type { SetupEnvironment } from "../config";
import type { FieldErrors } from "../validation";
import type { WizardData } from "../wizard";

export type StepProps = {
  env: SetupEnvironment;
  retryRegistration?: () => void;
  registration?: import("../api").RegistrationDetails;
  metadataMode?: "automatic" | "manual";
  metadataSource?: "url" | "document";
  metadataUrl?: string;
  setMetadataMode?: (mode: "automatic" | "manual") => void;
  setMetadataSource?: (source: "url" | "document") => void;
  setMetadataUrl?: (url: string) => void;
  context: SetupContext;
  data: WizardData;
  update: (patch: Partial<WizardData>) => void;
  errors: FieldErrors;
  probeSuccessful?: boolean;
  correcting?: boolean;
  replaceCredential?: boolean;
  onReplaceCredentialChange?: (replace: boolean) => void;
};
