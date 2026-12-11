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
