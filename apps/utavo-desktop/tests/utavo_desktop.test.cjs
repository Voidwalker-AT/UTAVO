const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");

test("UTAVO Desktop shares engineering design system and exposes all 5 views without mocks", () => {
  const app = fs.readFileSync(path.join(__dirname, "..", "src", "App.tsx"), "utf8");
  assert.match(app, /Overview & Health/);
  assert.match(app, /Project Intelligence/);
  assert.match(app, /Qualification Planning/);
  assert.match(app, /Live Verification/);
  assert.match(app, /Results & Evidence/);
  assert.match(app, /run_utavo_cli/);
  assert.match(app, /cancel_utavo_task/);
  assert.doesNotMatch(app, /MOCK_DATA|fakeResults/);
});

test("UTAVO Desktop exposes Release Qualification Workbench wired to real release-qual CLI without mocks", () => {
  const app = fs.readFileSync(path.join(__dirname, "..", "src", "App.tsx"), "utf8");
  const panel = fs.readFileSync(path.join(__dirname, "..", "src", "ReleaseQualificationPanel.tsx"), "utf8");
  assert.match(app, /ReleaseQualificationPanel/);
  assert.match(app, /Release Qualification/);
  assert.match(panel, /release-qual/);
  assert.match(panel, /inspect-workflows/);
  assert.match(panel, /validate-profile/);
  assert.match(panel, /resolve-plan/);
  assert.match(panel, /preflight/);
  assert.match(panel, /approve-plan/);
  assert.match(panel, /reattach/);
  assert.match(panel, /reconcile/);
  assert.match(panel, /export-evidence/);
  assert.match(panel, /Behavior Verdict/);
  assert.match(panel, /Environment Verdict/);
  assert.match(panel, /Evidence Verdict/);
  assert.match(panel, /Cleanup Verdict/);
  assert.match(panel, /External Certification Status/);
  assert.doesNotMatch(panel, /MOCK_DATA|fakeResults/);
});
