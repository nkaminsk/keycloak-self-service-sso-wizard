import { ContextHelp } from "../ContextHelp";
import {
  Alert,
  Form,
  FormGroup,
  FormHelperText,
  HelperText,
  HelperTextItem,
  Switch,
  Title,
} from "@patternfly/react-core";
import type { StepProps } from "./StepProps";

/** Final activation confirmation. Organization scope is fixed by the invitation. */
export const ActivateStep = ({ context, data, update, errors, probeSuccessful }: StepProps) => {
  const isRotation = context.purpose === "ROTATE_CREDENTIALS";
  const isMaintenance = context.purpose === "MAINTAIN";

  return (
    <Form>
      <Title headingLevel="h2" size="lg">
        {isRotation
          ? "Activate replacement credential"
          : isMaintenance
            ? "Apply tested changes"
            : "Activate"}
      </Title>
      <p className="pf-v5-u-mb-md">
        {isRotation
          ? "Apply the tested credential. All other connection settings stay the same."
          : isMaintenance
            ? "Apply only the tested changes. Account identity, username source, organization associations and login routing stay fixed."
            : "Enable your tested single sign-on connection."}
      </p>
      {!isRotation && !isMaintenance && (
        <FormGroup fieldId="hide-on-login">
          <div className="sso-test-requirement">
            <Switch
              id="hide-on-login"
              data-testid="hide-on-login"
              label="Hide the login-page button"
              isChecked={data.hideOnLogin}
              onChange={(_event, checked) => update({ hideOnLogin: checked })}
            />
            <ContextHelp label="sign-in access">
              Hide this connection’s sign-in button on the Keycloak login page. Applications can still
              send users directly to this connection.
              {context.organizationScoped && " Organization-scoped connections also follow Keycloak’s organization visibility rules."}
            </ContextHelp>
          </div>
        </FormGroup>
      )}
      {context.requireTwoSuccessfulTests && (
        <Alert
          variant={probeSuccessful ? "success" : "info"}
          isInline
          title={
            probeSuccessful
              ? "Both required sign-in tests passed"
              : "Complete both sign-in tests before activation"
          }
        >
          {probeSuccessful
            ? "Both sign-ins returned the same user ID. Confirmation is checked again on activation."
            : "Use the tests above to confirm the same user ID twice."}
        </Alert>
      )}
      {errors.requiredTests && <Alert variant="danger" isInline title={errors.requiredTests} />}
      {(isRotation || isMaintenance) && !context.requireTwoSuccessfulTests && !probeSuccessful && !errors.requiredTests && (
        <Alert variant="info" isInline title="Run a successful sign-in test before applying this update">
          Updates change how every existing user of this connection signs in, so they always need a successful test.
        </Alert>
      )}
      {!isRotation && !isMaintenance && !context.requireTwoSuccessfulTests && !probeSuccessful && (
        <FormGroup fieldId="accept-untested-risk">
          <Switch
            id="accept-untested-risk"
            aria-invalid={errors.acceptUntestedRisk ? true : undefined}
            aria-describedby={errors.acceptUntestedRisk ? "accept-untested-risk-error" : undefined}
            data-testid="accept-untested-risk"
            label="I accept the risk of activating without a successful sign-in test"
            isChecked={data.acceptUntestedRisk}
            onChange={(_event, checked) => update({ acceptUntestedRisk: checked })}
          />
          {errors.acceptUntestedRisk && (
            <FormHelperText>
              <HelperText>
                <HelperTextItem id="accept-untested-risk-error" variant="error">
                  {errors.acceptUntestedRisk}
                </HelperTextItem>
              </HelperText>
            </FormHelperText>
          )}
        </FormGroup>
      )}
    </Form>
  );
};
