import { reportView } from "../public/js/nca.js";
export { isCurrentReport, reportView, staleAssessment } from "../public/js/nca.js";
import { z } from "zod";

export const ncaOption = z.enum(["moderate", "advanced", "both"]).optional()
  .describe("Return a Saudi NCS-2:2026 assessment for this level, or compare both. This reuses the same observations.");

type Outcome = "pass" | "fail" | "review" | "inconclusive" | "not_assessed" | "not_applicable";

export interface NCAAssessment {
  edition: string;
  revision: number;
  scope: string;
  groups: Array<{ owner: string; issue: string; checks: number[] }>;
  checks: Array<{
    item: string;
    clause: string;
    observed: string;
    moderate: Outcome;
    advanced: Outcome;
    action: string;
  }>;
}

export type ReportView = NonNullable<ReturnType<typeof reportView>>;
