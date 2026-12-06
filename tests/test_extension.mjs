import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import {
  buildCacheKey,
  extractDomain,
  isLocalOrBackendUrl,
  isSupportedHttpUrl,
  normalizeUserInputUrl,
  sanitizeUrl,
} from "../extension/scripts/url-utils.js";
import { getTranslations, SUPPORTED_LANGUAGES } from "../extension/scripts/i18n.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const extDir = path.resolve(__dirname, "..", "extension");

// 1. Validate manifest.json & static-rules.json
const manifest = JSON.parse(fs.readFileSync(path.join(extDir, "manifest.json"), "utf-8"));
assert.equal(manifest.manifest_version, 3);
assert.ok(manifest.permissions.includes("declarativeNetRequest"));
assert.ok(manifest.permissions.includes("webNavigation"));
assert.ok(manifest.permissions.includes("storage"));
assert.ok(manifest.permissions.includes("alarms"));
assert.ok(
  Array.isArray(manifest.content_scripts) &&
    manifest.content_scripts.some((cs) => cs.js?.includes("content/link-hover.js"))
);

const staticRules = JSON.parse(fs.readFileSync(path.join(extDir, "rules", "static-rules.json"), "utf-8"));
assert.ok(Array.isArray(staticRules) && staticRules.length >= 1);
for (const rule of staticRules) {
  assert.equal(rule.action.type, "redirect");
  assert.ok(rule.action.redirect.extensionPath.startsWith("/warning/warning.html"));
}

// 2. Validate URL filtering and sanitization
assert.equal(isSupportedHttpUrl("https://example.com/path?a=1"), true);
assert.equal(isSupportedHttpUrl("http://localhost:8000/test"), true);
assert.equal(isSupportedHttpUrl("chrome://extensions"), false);
assert.equal(isSupportedHttpUrl("chrome-extension://abcd/popup.html"), false);
assert.equal(isSupportedHttpUrl("about:blank"), false);
assert.equal(isSupportedHttpUrl("javascript:alert(1)"), false);

assert.equal(normalizeUserInputUrl("example.com/login"), "https://example.com/login");
assert.equal(extractDomain("https://Sub.Example.COM/path"), "sub.example.com");
assert.equal(sanitizeUrl("https://example.com/login?token=secret#frag"), "https://example.com/login");
assert.equal(buildCacheKey("HTTPS://Example.COM/a?x=1"), "https://example.com/a");
assert.equal(isLocalOrBackendUrl("http://127.0.0.1:8000/dashboard", "http://127.0.0.1:8000"), true);
assert.equal(isLocalOrBackendUrl("http://localhost:3000/app", "http://127.0.0.1:8000"), true);
assert.equal(isLocalOrBackendUrl("https://www.google.com", "http://127.0.0.1:8000"), false);

// 3. Validate localization support (English, Hindi, Hinglish)
assert.deepEqual(SUPPORTED_LANGUAGES, ["en", "hi", "hinglish"]);
for (const lang of SUPPORTED_LANGUAGES) {
  const dict = getTranslations(lang);
  assert.ok(dict.analyze && dict.visitedSitesLink && dict.savePrefs);
}

console.log("All extension MV3 manifest, DNR rules, i18n, and url-utils tests PASSED.");
