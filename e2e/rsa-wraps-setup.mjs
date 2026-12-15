// The run's first step (playwright.config.ts, globalSetup): forget what an
// earlier run's servers noted as they stopped (rsa-wraps.mjs).
import fs from "node:fs";

import { REPORT } from "./rsa-wraps.mjs";

export default async function setup() {
  fs.rmSync(REPORT, { force: true });
}
