// server/index.js
const express = require("express");
const axios = require("axios");
const cors = require("cors");
const app = express();

app.use(cors());
app.use(express.json());
app.use(express.static("public")); // your React build

const OWASP_CATEGORIES = {
  "A01": "Broken Access Control",
  "A02": "Cryptographic Failures",
  "A03": "Injection",
  "A05": "Security Misconfiguration",
  "A06": "Vulnerable and Outdated Components",
  "A07": "Identification and Authentication Failures",
  "A09": "Security Logging and Monitoring Failures",
};

// return whether a URL is HTTPS or not
function isHttps(url) {
  try {
    const u = new URL(url);
    return u.protocol === "https:";
  } catch {
    return false;
  }
}

// simple heuristics on HTTP response
async function scanUrl(url) {
  const findings = [];

  const startTime = Date.now();
  let duration = 0;

  try {
    const res = await axios.get(url, {
      timeout: 15000,
      maxRedirects: 5,
      // do not reject unsigned certs if you want to scan real‑world sites
      validateStatus: () => true,
    });

    const status = res.status;
    const headers = Object.fromEntries(
      Object.entries(res.headers).map(([k, v]) => [
        k.toLowerCase(),
        v.toString(),
      ])
    );
    const bodyText = res.data?.toString() || "";
    const lines = bodyText.slice(0, 50000).split("\n"); // limit to avoid OOM

    duration = Date.now() - startTime;

    const isHttpsOnly = isHttps(url);

    // --- security headers checks ---
    const hasCsp = headers["content-security-policy"];
    const hasHsts = headers["strict-transport-security"];
    const hasXcto = headers["x-content-type-options"];
    const hasXfo = headers["x-frame-options"];
    const hasReferrer = headers["referrer-policy"];
    const hasPermissions = headers["permissions-policy"];

    if (!hasCsp) {
      findings.push({
        id: "no_csp",
        severity: "High",
        owasp: "A05",
        title: "Content Security Policy missing",
        evidence: "No CSP header detected on the target page.",
        improvement:
          "Define a restrictive CSP, avoid unsafe-inline, and allow only trusted origins.",
      });
    }

    if (!hasHsts && isHttpsOnly) {
      findings.push({
        id: "no_hsts",
        severity: "High",
        owasp: "A02",
        title: "HSTS header missing",
        evidence: "Target uses HTTPS but no HSTS declaration.",
        improvement:
          "Add Strict-Transport-Security with long max-age, includeSubDomains, and consider preload.",
      });
    }

    if (!hasXcto) {
      findings.push({
        id: "no_xcto",
        severity: "Medium",
        owasp: "A05",
        title: "X-Content-Type-Options missing",
        evidence: "No X-Content-Type-Options: nosniff header.",
        improvement: "Add X-Content-Type-Options: nosniff to all responses.",
      });
    }

    if (!hasXfo && !headers["content-security-policy"]?.includes("frame-ancestors")) {
      findings.push({
        id: "no_xfo",
        severity: "Medium",
        owasp: "A05",
        title: "Frame‑ancestry protection missing",
        evidence: "No X-Frame-Options or frame‑ancestors CSP.",
        improvement:
          "Use X-Frame-Options: DENY or frame-ancestors CSP directive to prevent clickjacking.",
      });
    }

    if (!hasReferrer) {
      findings.push({
        id: "no_referrer",
        severity: "Low",
        owasp: "A05",
        title: "Referrer‑Policy missing",
        evidence: "No referrer-policy header.",
        improvement:
          "Set a strong referrer‑policy (e.g., strict-origin‑when‑cross‑origin).",
      });
    }

    if (!hasPermissions) {
      findings.push({
        id: "no_permissions",
        severity: "Low",
        owasp: "A05",
        title: "Permissions‑Policy missing",
        evidence: "No permissions-policy header.",
        improvement:
          "Use permissions‑policy to limit browser APIs (camera, microphone, etc.).",
      });
    }

    // --- transport / protocol ---
    if (!isHttpsOnly) {
      findings.push({
        id: "insecure_transport",
        severity: "High",
        owasp: "A02",
        title: "Insecure HTTP detected",
        evidence: "Target URL is not HTTPS.",
        improvement:
          "Redirect all HTTP to HTTPS, obtain a valid TLS certificate, and enforce HSTS.",
      });
    }

    // --- inline scripts / basic injection‑prone hints ---
    const inlineScriptCount = (bodyText.match(/<script(?![^>]*src=)/gi) || []).length;
    if (inlineScriptCount > 5) {
      findings.push({
        id: "many_inline_scripts",
        severity: "Medium",
        owasp: "A03",
        title: "Many inline scripts",
        evidence: `Found ${inlineScriptCount} inline script blocks.`,
        improvement:
          "Move logic to bundled files, use CSP nonces/hashes, and avoid eval‑like patterns.",
      });
    }

    // --- client‑side secrets / API exposure ---
    const endpointHints = lines
      .join("\n")
      .match(/\/api\/[a-z0-9_\-\\/]+|\\/admin|\\/graphql|\\/wp\\-admin/gi) || [];
    if (endpointHints.length > 3) {
      findings.push({
        id: "exposed_endpoints",
        severity: "Medium",
        owasp: "A01",
        title: "Potential endpoint exposure",
        evidence: `Detected several API/admin paths: ${JSON.stringify(
          endpointHints.slice(0, 4)
        )}.`,
        improvement:
          "Review public exposure, require authentication, and remove debug‑mode endpoints.",
      });
    }

    // --- simple JS library hints ---
    const libHints = lines
      .join("\n")
      .match(
        /jquery-1\.[0-9.]+|jquery-2\.[0-9.]+|angular\.js|backbone|lodash@3|bootstrap@3/gi
      ) || [];
    if (libHints.length > 0) {
      findings.push({
        id: "old_library_hints",
        severity: "Medium",
        owasp: "A06",
        title: "Deprecated library hints",
        evidence: `Old library patterns: ${JSON.stringify(
          Array.from(new Set(libHints))
        )}.`,
        improvement:
          "Audit client‑side dependencies, upgrade to supported versions, and monitor for CVEs.",
      });
    }

    // --- password fields / auth hints ---
    if (bodyText.toLowerCase().includes('type="password"')) {
      findings.push({
        id: "password_fields",
        severity: "Medium",
        owasp: "A07",
        title: "Login‑style form detected",
        evidence: "Page includes password input.",
        improvement:
          "Ensure server‑side auth validation, MFA, rate‑limiting, and secure session cookies.",
      });
    }

    // --- no issues found ---
    if (findings.length === 0) {
      findings.push({
        id: "no_obvious_vulnerabilities",
        severity: "Low",
        owasp: "A09",
        title: "No obvious front‑end issues found",
        evidence:
          "Current scan detected a reasonably strong visible security posture.",
        improvement:
          "Continue with deeper testing (authenticated flows, SAST, DAST, dependency scanning).",
      });
    }

    // --- score calculation ---
    const scoreWeight = {
      Critical: 18,
      High: 12,
      Medium: 7,
      Low: 3,
    };
    const score = findings.reduce(
      (sum, f) => sum + (scoreWeight[f.severity] || 0),
      0
    );
    const finalScore = Math.max(8, Math.round(100 - score));

    return {
      success: true,
      target: url,
      status,
      duration,
      score: finalScore,
      issues: findings.map((f) => ({
        ...f,
        owaspLabel: OWASP_CATEGORIES[f.owasp],
      })),
    };

  } catch (error) {
    return {
      success: false,
      target: url,
      error:
        axios.isAxiosError(error) && error.response
          ? `${error.response.status} ${error.response.statusText}`
          : error.message || "Unknown error",
      duration: Date.now() - startTime,
    };
  }
}

// --- API routes ---
app.post("/api/scan", async (req, res) => {
  const { url, profile = "balanced" } = req.body;

  if (!url || typeof url !== "string") {
    return res.status(400).json({ error: "Invalid URL" });
  }

  const result = await scanUrl(url.trim());

  res.json(result);
});

// --- BULK SCAN ---
app.post("/api/bulk-scan", async (req, res) => {
  const { urls, profile = "balanced" } = req.body;

  if (!Array.isArray(urls)) {
    return res.status(400).json({ error: "urls must be an array" });
  }

  const results = await Promise.all(
    urls.slice(0, 50).map((url) => scanUrl(url.trim())) // cap bulk to 50 for demo
  );

  res.json({ results });
});

const PORT = process.env.PORT || 3001;
app.listen(PORT, () => {
  console.log(`OWASP scanner API listening on http://localhost:${PORT}`);
});
