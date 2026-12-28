// SPDX-License-Identifier: MPL-2.0

import type { FlowRuntimeStatus } from "../../../packages/core/src/index.js";

export type RuntimeBadgeTone = "neutral" | "ok" | "warn" | "err" | "info";

export interface FlowRuntimeControlsInput {
  status: FlowRuntimeStatus | null;
  flowRevision: number;
  busy: boolean;
  hasUnsavedChanges: boolean;
}

export interface FlowRuntimeControls {
  state: string;
  deployed: boolean;
  outdated: boolean;
  badgeLabel: string;
  badgeTone: RuntimeBadgeTone;
  showDeploy: boolean;
  showUndeploy: boolean;
  deployLabel: string;
  deployDisabled: boolean;
  deployTitle: string;
  undeployDisabled: boolean;
  startLabel: string;
  startDisabled: boolean;
  startTitle: string;
  pauseDisabled: boolean;
  stopDisabled: boolean;
}

export function computeFlowRuntimeControls(input: FlowRuntimeControlsInput): FlowRuntimeControls {
  const { status, flowRevision, busy, hasUnsavedChanges } = input;
  const state = (status?.state ?? "STOPPED").toUpperCase();
  const transitioning = state === "STARTING" || state === "STOPPING";
  const deployed = Boolean(
    status && ((status.deployed_at_ns ?? 0) > 0 || (status.started_at_ns ?? 0) > 0 || state !== "STOPPED"),
  );
  const outdated = Boolean(
    deployed && status?.revision != null && flowRevision > 0 && status.revision !== flowRevision,
  );

  let badgeLabel = state;
  let badgeTone: RuntimeBadgeTone = "info";
  if (!deployed) {
    badgeLabel = "NOT DEPLOYED";
    badgeTone = "neutral";
  } else if (state === "STOPPED") {
    badgeLabel = "DEPLOYED · STOPPED";
    badgeTone = "info";
  } else if (state === "STARTED") {
    badgeTone = "ok";
  } else if (state === "PAUSED") {
    badgeTone = "warn";
  } else if (state === "DEGRADED") {
    badgeTone = "err";
  }

  const showDeploy = !deployed || outdated;
  const showUndeploy = deployed;
  const deployLabel = !deployed ? "Deploy" : "Redeploy";
  const deployDisabled = busy || transitioning || hasUnsavedChanges || (deployed && !outdated);
  let deployTitle = `Compile and deploy revision ${flowRevision}`;
  if (hasUnsavedChanges) {
    deployTitle = "Save changes before deploying";
  } else if (deployed && !outdated) {
    deployTitle = `Revision ${flowRevision} is already deployed`;
  } else if (outdated) {
    deployTitle = `Redeploy revision ${flowRevision} (deployed: rev ${status?.revision})`;
  }

  const startLabel = state === "PAUSED" ? "Resume" : "Start";
  const startDisabled = busy || transitioning || !deployed || state === "STARTED";
  let startTitle = startLabel === "Resume" ? "Resume flow processing" : "Start flow";
  if (!deployed) {
    startTitle = "Deploy flow before starting";
  } else if (state === "STARTED") {
    startTitle = "Flow is already running";
  }

  return {
    state,
    deployed,
    outdated,
    badgeLabel,
    badgeTone,
    showDeploy,
    showUndeploy,
    deployLabel,
    deployDisabled,
    deployTitle,
    undeployDisabled: busy || transitioning || !deployed,
    startLabel,
    startDisabled,
    startTitle,
    pauseDisabled: busy || transitioning || state !== "STARTED",
    stopDisabled: busy || transitioning || state === "STOPPED",
  };
}
