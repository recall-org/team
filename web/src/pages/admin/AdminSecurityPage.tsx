import { KmsControlsPanel } from "./security/KmsControlsPanel";
import { PiiPatternsPanel } from "./security/PiiPatternsPanel";
import { WebhookSecretPanel } from "./security/WebhookSecretPanel";
import { RetractedPurgePanel } from "./security/RetractedPurgePanel";

export function AdminSecurityPage() {
  return (
    <div className="space-y-5">
      <h1 className="m-0 text-[20px] font-semibold tracking-[-0.02em]">
        Security and Integrations
      </h1>
      <KmsControlsPanel />
      <PiiPatternsPanel />
      <WebhookSecretPanel />
      <RetractedPurgePanel />
    </div>
  );
}
