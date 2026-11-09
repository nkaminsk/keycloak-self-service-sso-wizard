import { ContextHelp } from "../ContextHelp";
import {
  Alert,
  Button,
  DescriptionList,
  DescriptionListDescription,
  DescriptionListGroup,
  DescriptionListTerm,
  Label,
  Title,
} from "@patternfly/react-core";
import { policyMappersFor, type ProviderType } from "../wizard";
import type { StepProps } from "./StepProps";
import { IntroText } from "../IntroText";
import { loginPageSummary } from "../loginPage";

const PROVIDER_LABELS: Record<string, string> = {
  saml: "Custom SAML",
  oidc: "Custom OIDC",
};

export const WelcomeStep = ({ context, data, update, correcting }: StepProps) => {
  const isRotation = context.purpose === "ROTATE_CREDENTIALS";
  const isMaintenance = context.purpose === "MAINTAIN";

  return (
    <>
      <IntroText text={context.branding?.introduction} />
      <Title headingLevel="h2" size="lg" className="pf-v5-u-mb-md">
        {isRotation
          ? "Update single sign-on credentials"
          : isMaintenance
            ? "Update single sign-on"
            : "Choose connection type"}
      </Title>
      {isMaintenance ? (
        <>
          <p className="pf-v5-u-mb-md">
            Choose changes, test sign-in, then apply them to your existing connection.
          </p>
          <Alert variant="info" isInline title="Existing connection stays active">
            The provider identity, account identifier, username source, organization associations, and login
            routing stay fixed.
          </Alert>
        </>
      ) : isRotation ? (
        <>
          <p className="pf-v5-u-mb-md">
            Replace your client secret or SAML signing certificate, test it, then activate it.
          </p>
          <Alert
            variant="info"
            isInline
            title="Only the credential can change"
            className="pf-v5-u-mb-md"
          >
            Endpoints, mappings, organization routing and login-page settings stay fixed. Your live
            connection stays unchanged until activation.
          </Alert>
        </>
      ) : (
        <p className="pf-v5-u-mb-md">
          Connect your identity provider, test sign-in, then activate single sign-on.
          <ContextHelp label="setup access">
            You need access to configure an application in your identity provider and an account to
            test sign-in. A Keycloak administrator account is not needed.
          </ContextHelp>
        </p>
      )}

      {context.requireTwoSuccessfulTests && (
        <Alert
          variant="info"
          isInline
          title="Two successful sign-in tests required"
          className="pf-v5-u-mb-md"
        >
          Sign in twice with the same identity-provider account. Both tests must confirm the same
          user ID.
        </Alert>
      )}

      {!isRotation && !isMaintenance && (
        <div className="sso-connection-options" role="group" aria-label="Connection type">
          {context.allowedProviderTypes.filter(type => type === "oidc" || type === "saml").map(type => (
            <Button
              key={type}
              id={`provider-type-${type}`}
              data-testid={`provider-type-${type}`}
              variant={data.providerType === type ? "primary" : "secondary"}
              aria-pressed={data.providerType === type}
              isDisabled={(context.draftCreated || correcting) && type !== data.providerType}
              onClick={() => {
                if (type !== data.providerType) update({
                  providerType: type as ProviderType,
                  mappers: policyMappersFor(type as ProviderType, context.mappingRules, context.defaultMappingTargets),
                });
              }}
            >
              {PROVIDER_LABELS[type]}
            </Button>
          ))}
        </div>
      )}
      <DescriptionList isHorizontal className="pf-v5-u-mt-md">
        {context.organizationScoped && context.organizationDisplayName && (
          <DescriptionListGroup>
            <DescriptionListTerm>{context.shared ? "Organizations" : "Organization"}</DescriptionListTerm>
            <DescriptionListDescription data-testid="org-display-name">
              {context.organizationDisplayName}
            </DescriptionListDescription>
          </DescriptionListGroup>
        )}
        {!isRotation && !isMaintenance && (
          <DescriptionListGroup>
            <DescriptionListTerm>Login page</DescriptionListTerm>
            <DescriptionListDescription data-testid="login-page-summary">{loginPageSummary(context)}</DescriptionListDescription>
          </DescriptionListGroup>
        )}
        {(isRotation || isMaintenance) && <DescriptionListGroup>
          <DescriptionListTerm>Provider type</DescriptionListTerm>
          <DescriptionListDescription>
            <Label>{data.providerType.toUpperCase()}</Label>
          </DescriptionListDescription>
        </DescriptionListGroup>}
      </DescriptionList>
    </>
  );
};
