// SPDX-License-Identifier: MPL-2.0

import { describe, expect, it } from "vitest";
import type { FlowRuntimeStatus } from "../../../packages/core/src/index.js";
import { computeFlowRuntimeControls } from "./flow-runtime-controls.js";

function status(overrides: Partial<FlowRuntimeStatus>): FlowRuntimeStatus {
  return {
    flow_id: "f1",
    name: "Demo",
    revision: 1,
    state: "STOPPED",
    stats: { flow_id: "f1", received: 0, filtered: 0, queued: 0, sent: 0, errored: 0 },
    ...overrides,
  };
}

describe("computeFlowRuntimeControls", () => {
  it("handles not-deployed flows", () => {
    const c = computeFlowRuntimeControls({ status: null, flowRevision: 1, busy: false, hasUnsavedChanges: false });
    expect(c.deployed).toBe(false);
    expect(c.outdated).toBe(false);
    expect(c.badgeLabel).toBe("NOT DEPLOYED");
    expect(c.badgeTone).toBe("neutral");
    expect(c.showDeploy).toBe(true);
    expect(c.showUndeploy).toBe(false);
    expect(c.deployLabel).toBe("Deploy");
    expect(c.deployDisabled).toBe(false);
    expect(c.deployTitle).toBe("Compile and deploy revision 1");
    expect(c.undeployDisabled).toBe(true);
    expect(c.startLabel).toBe("Start");
    expect(c.startDisabled).toBe(true);
    expect(c.startTitle).toBe("Deploy flow before starting");
    expect(c.pauseDisabled).toBe(true);
    expect(c.stopDisabled).toBe(true);
  });

  it("handles deployed and stopped flows at current revision", () => {
    const c = computeFlowRuntimeControls({
      status: status({ state: "STOPPED", revision: 2, deployed_at_ns: 1000 }),
      flowRevision: 2,
      busy: false,
      hasUnsavedChanges: false,
    });
    expect(c.deployed).toBe(true);
    expect(c.outdated).toBe(false);
    expect(c.badgeLabel).toBe("DEPLOYED · STOPPED");
    expect(c.badgeTone).toBe("info");
    expect(c.showDeploy).toBe(false);
    expect(c.showUndeploy).toBe(true);
    expect(c.deployDisabled).toBe(true);
    expect(c.undeployDisabled).toBe(false);
    expect(c.startDisabled).toBe(false);
    expect(c.pauseDisabled).toBe(true);
    expect(c.stopDisabled).toBe(true);
  });

  it("handles started flows at current revision", () => {
    const c = computeFlowRuntimeControls({
      status: status({ state: "STARTED", revision: 3, started_at_ns: 2000 }),
      flowRevision: 3,
      busy: false,
      hasUnsavedChanges: false,
    });
    expect(c.badgeLabel).toBe("STARTED");
    expect(c.badgeTone).toBe("ok");
    expect(c.showDeploy).toBe(false);
    expect(c.showUndeploy).toBe(true);
    expect(c.undeployDisabled).toBe(false);
    expect(c.startDisabled).toBe(true);
    expect(c.startTitle).toBe("Flow is already running");
    expect(c.pauseDisabled).toBe(false);
    expect(c.stopDisabled).toBe(false);
  });

  it("handles paused flows", () => {
    const c = computeFlowRuntimeControls({
      status: status({ state: "PAUSED", revision: 1, deployed_at_ns: 1000 }),
      flowRevision: 1,
      busy: false,
      hasUnsavedChanges: false,
    });
    expect(c.badgeLabel).toBe("PAUSED");
    expect(c.badgeTone).toBe("warn");
    expect(c.showUndeploy).toBe(true);
    expect(c.startLabel).toBe("Resume");
    expect(c.startDisabled).toBe(false);
    expect(c.pauseDisabled).toBe(true);
    expect(c.stopDisabled).toBe(false);
  });

  it("handles degraded flows", () => {
    const c = computeFlowRuntimeControls({
      status: status({ state: "DEGRADED", revision: 1, deployed_at_ns: 1000 }),
      flowRevision: 1,
      busy: false,
      hasUnsavedChanges: false,
    });
    expect(c.badgeLabel).toBe("DEGRADED");
    expect(c.badgeTone).toBe("err");
    expect(c.startDisabled).toBe(false);
    expect(c.pauseDisabled).toBe(true);
    expect(c.stopDisabled).toBe(false);
  });

  it("shows Redeploy and Undeploy when deployed revision is outdated", () => {
    const c = computeFlowRuntimeControls({
      status: status({ state: "STARTED", revision: 1, deployed_at_ns: 1000 }),
      flowRevision: 2,
      busy: false,
      hasUnsavedChanges: false,
    });
    expect(c.outdated).toBe(true);
    expect(c.showDeploy).toBe(true);
    expect(c.showUndeploy).toBe(true);
    expect(c.deployLabel).toBe("Redeploy");
    expect(c.deployDisabled).toBe(false);
    expect(c.deployTitle).toBe("Redeploy revision 2 (deployed: rev 1)");
  });

  it("disables Deploy when there are unsaved changes", () => {
    const c = computeFlowRuntimeControls({
      status: status({ state: "STARTED", revision: 1, deployed_at_ns: 1000 }),
      flowRevision: 2,
      busy: false,
      hasUnsavedChanges: true,
    });
    expect(c.deployDisabled).toBe(true);
    expect(c.deployTitle).toBe("Save changes before deploying");
  });

  it("disables all actions while transitioning or busy", () => {
    for (const st of ["STARTING", "STOPPING"] as const) {
      const c = computeFlowRuntimeControls({
        status: status({ state: st, revision: 1, deployed_at_ns: 1000 }),
        flowRevision: 1,
        busy: false,
        hasUnsavedChanges: false,
      });
      expect(c.deployDisabled).toBe(true);
      expect(c.undeployDisabled).toBe(true);
      expect(c.startDisabled).toBe(true);
      expect(c.pauseDisabled).toBe(true);
      expect(c.stopDisabled).toBe(true);
    }
    const busyCtrl = computeFlowRuntimeControls({
      status: status({ state: "STARTED", revision: 1, deployed_at_ns: 1000 }),
      flowRevision: 2,
      busy: true,
      hasUnsavedChanges: false,
    });
    expect(busyCtrl.deployDisabled).toBe(true);
    expect(busyCtrl.undeployDisabled).toBe(true);
    expect(busyCtrl.startDisabled).toBe(true);
    expect(busyCtrl.pauseDisabled).toBe(true);
    expect(busyCtrl.stopDisabled).toBe(true);
  });
});
