package main

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

func prepare(caDir, profilePath string) error {
	profile, err := loadRuntimeProfile(profilePath)
	if err != nil {
		return err
	}
	ca, err := ensureCA(caDir, "")
	if err != nil {
		return err
	}
	// Make sure ca.der is present for older CA dirs.
	if err := writeFileIfChanged(filepath.Join(caDir, "ca.der"), ca.der, 0o644); err != nil {
		return err
	}
	if err := prepareChromiumExtension(caDir, &profile); err != nil {
		return err
	}
	if err := prepareFirefoxExtension(caDir, &profile); err != nil {
		return err
	}
	if err := preparePolicies(caDir, ca, &profile); err != nil {
		return err
	}
	return nil
}

func prepareChromiumExtension(caDir string, profile *RuntimeProfile) error {
	dir := filepath.Join(caDir, "ext-chromium")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	manifest := map[string]any{
		"manifest_version": 3,
		"name":             "Sandbox Browser Profile",
		"version":          "1.0",
		"description":      "Consistent navigator/screen/WebGL profile injected by Sandbox",
		"permissions":      []string{"webRequest", "webRequestAuthProvider"},
		"host_permissions": []string{"<all_urls>"},
		"background":       map[string]any{"service_worker": "background.js"},
		"content_scripts": []map[string]any{{
			"matches":    []string{"<all_urls>"},
			"js":         []string{"patch.js"},
			"run_at":     "document_start",
			"world":      "MAIN",
			"all_frames": true,
		}},
	}
	manifestJSON, _ := json.MarshalIndent(manifest, "", "  ")
	if err := writeFileIfChanged(filepath.Join(dir, "manifest.json"), append(manifestJSON, '\n'), 0o644); err != nil {
		return err
	}
	patch := buildPatchScript(profile, false)
	if err := writeFileIfChanged(filepath.Join(dir, "patch.js"), []byte(patch), 0o644); err != nil {
		return err
	}
	// The daemon overwrites background.js with per-start proxy credentials; keep an existing file.
	bgPath := filepath.Join(dir, "background.js")
	if _, err := os.Stat(bgPath); err != nil {
		defaultBg := "// Proxy authentication credentials are injected by the daemon per start.\n"
		if err := writeFileIfChanged(bgPath, []byte(defaultBg), 0o644); err != nil {
			return err
		}
	}
	return nil
}

func prepareFirefoxExtension(caDir string, profile *RuntimeProfile) error {
	srcDir := filepath.Join(caDir, "ext-firefox-src")
	if err := os.MkdirAll(srcDir, 0o755); err != nil {
		return err
	}
	manifest := map[string]any{
		"manifest_version": 2,
		"name":             "Sandbox Browser Profile",
		"version":          "1.0",
		"description":      "Consistent navigator/screen/WebGL profile injected by Sandbox",
		"applications": map[string]any{
			"gecko": map[string]any{"id": "sandbox-browser-profile@localhost", "strict_min_version": "115.0"},
		},
		"content_scripts": []map[string]any{{
			"matches":    []string{"<all_urls>"},
			"js":         []string{"patch.js"},
			"run_at":     "document_start",
			"all_frames": true,
		}},
	}
	manifestJSON, _ := json.MarshalIndent(manifest, "", "  ")
	if err := writeFileIfChanged(filepath.Join(srcDir, "manifest.json"), append(manifestJSON, '\n'), 0o644); err != nil {
		return err
	}
	patch := buildPatchScript(profile, true)
	if err := writeFileIfChanged(filepath.Join(srcDir, "patch.js"), []byte(patch), 0o644); err != nil {
		return err
	}
	xpiPath := filepath.Join(caDir, "firefox-ext.xpi")
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, name := range []string{"manifest.json", "patch.js"} {
		data, err := os.ReadFile(filepath.Join(srcDir, name))
		if err != nil {
			return err
		}
		w, err := zw.Create(name)
		if err != nil {
			return err
		}
		if _, err := w.Write(data); err != nil {
			return err
		}
	}
	if err := zw.Close(); err != nil {
		return err
	}
	if err := writeFileIfChanged(xpiPath, buf.Bytes(), 0o644); err != nil {
		return err
	}
	return nil
}

func preparePolicies(caDir string, ca *boxCA, profile *RuntimeProfile) error {
	certB64 := ca.certBase64()
	chromiumPolicy := map[string]any{
		"CACertificates": []string{certB64},
	}
	chromiumJSON, _ := json.MarshalIndent(chromiumPolicy, "", "  ")
	if err := writeFileIfChanged(filepath.Join(caDir, "chromium-policy.json"), append(chromiumJSON, '\n'), 0o644); err != nil {
		return err
	}
	prefs := map[string]any{
		"general.useragent.override":    map[string]any{"Value": profile.Headers.UserAgent, "Status": "locked"},
		"general.platform.override":     map[string]any{"Value": profile.JS.Platform, "Status": "locked"},
		"intl.accept_languages":         map[string]any{"Value": strings.Join(profile.JS.Languages, ", "), "Status": "locked"},
		"xpinstall.signatures.required": map[string]any{"Value": false, "Status": "locked"},
	}
	if profile.JS.Oscpu != "" {
		prefs["general.oscpu.override"] = map[string]any{"Value": profile.JS.Oscpu, "Status": "locked"}
	}
	firefoxPolicy := map[string]any{
		"policies": map[string]any{
			"Certificates": map[string]any{
				"ImportEnterpriseRoots": true,
				"Install":               []string{certB64},
			},
			"Extensions": map[string]any{
				"Install": []string{"file:///tmp/.sandbox-firefox-ext.xpi"},
			},
			"Preferences": prefs,
		},
	}
	firefoxJSON, _ := json.MarshalIndent(firefoxPolicy, "", "  ")
	if err := writeFileIfChanged(filepath.Join(caDir, "firefox-policy.json"), append(firefoxJSON, '\n'), 0o644); err != nil {
		return err
	}
	return nil
}

func buildPatchScript(profile *RuntimeProfile, firefox bool) string {
	cfg := map[string]any{
		"userAgent":           profile.JS.UserAgent,
		"platform":            profile.JS.Platform,
		"vendor":              profile.JS.Vendor,
		"oscpu":               profile.JS.Oscpu,
		"hardwareConcurrency": profile.JS.HardwareConcurrency,
		"deviceMemory":        profile.JS.DeviceMemory,
		"maxTouchPoints":      profile.JS.MaxTouchPoints,
		"language":            profile.JS.Language,
		"languages":           profile.JS.Languages,
		"webglVendor":         profile.JS.WebGLVendor,
		"webglRenderer":       profile.JS.WebGLRenderer,
		"screen":              profile.JS.Screen,
		"timezone":            profile.JS.Timezone,
		"mobile":              profile.JS.Mobile,
		"userAgentData":       profile.JS.UserAgentData,
	}
	cfgJSON, _ := json.Marshal(cfg)
	if firefox {
		return `(() => {
  "use strict";
  const cfg = ` + string(cfgJSON) + `;
  const page = (typeof window !== "undefined" && window.wrappedJSObject) || window;
  const define = (obj, prop, value) => {
    try {
      Object.defineProperty(obj, prop, { configurable: true, enumerable: true, get: () => value });
    } catch (e) {}
  };
  const patch = () => {
    const NP = page.Navigator && page.Navigator.prototype;
    if (NP) {
      define(NP, "userAgent", cfg.userAgent);
      define(NP, "platform", cfg.platform);
      define(NP, "vendor", cfg.vendor);
      if (cfg.oscpu !== undefined && cfg.oscpu !== "") define(NP, "oscpu", cfg.oscpu);
      define(NP, "hardwareConcurrency", cfg.hardwareConcurrency);
      if (cfg.deviceMemory !== undefined) define(NP, "deviceMemory", cfg.deviceMemory);
      define(NP, "maxTouchPoints", cfg.maxTouchPoints);
      define(NP, "language", cfg.language);
      define(NP, "languages", Object.freeze([...cfg.languages]));
      define(NP, "webdriver", false);
    }
    const SP = page.Screen && page.Screen.prototype;
    if (SP && cfg.screen) {
      define(SP, "width", cfg.screen.width);
      define(SP, "height", cfg.screen.height);
      define(SP, "availWidth", cfg.screen.availWidth);
      define(SP, "availHeight", cfg.screen.availHeight);
      define(SP, "colorDepth", cfg.screen.colorDepth);
      define(SP, "pixelDepth", cfg.screen.pixelDepth);
    }
    const patchGL = (proto) => {
      if (!proto || !proto.getParameter) return;
      const orig = proto.getParameter;
      proto.getParameter = function (p) {
        if (p === 0x1F00 || p === 0x9245) return cfg.webglVendor;
        if (p === 0x1F01 || p === 0x9246) return cfg.webglRenderer;
        return orig.apply(this, arguments);
      };
    };
    patchGL(page.WebGLRenderingContext && page.WebGLRenderingContext.prototype);
    patchGL(page.WebGL2RenderingContext && page.WebGL2RenderingContext.prototype);
  };
  try {
    if (typeof exportFunction === "function" && window.wrappedJSObject) {
      patch();
    } else {
      patch();
    }
  } catch (e) {}
})();
`
	}
	return `(() => {
  "use strict";
  const cfg = ` + string(cfgJSON) + `;
  const define = (proto, prop, getter) => {
    try {
      const d = Object.getOwnPropertyDescriptor(proto, prop);
      Object.defineProperty(proto, prop, { configurable: true, enumerable: d ? d.enumerable : true, get: getter });
    } catch (e) {}
  };
  const NP = Navigator.prototype;
  define(NP, "userAgent", () => cfg.userAgent);
  define(NP, "platform", () => cfg.platform);
  define(NP, "vendor", () => cfg.vendor);
  if (cfg.oscpu !== undefined && cfg.oscpu !== "") define(NP, "oscpu", () => cfg.oscpu);
  define(NP, "hardwareConcurrency", () => cfg.hardwareConcurrency);
  if (cfg.deviceMemory !== undefined) define(NP, "deviceMemory", () => cfg.deviceMemory);
  define(NP, "maxTouchPoints", () => cfg.maxTouchPoints);
  define(NP, "language", () => cfg.language);
  define(NP, "languages", () => Object.freeze([...cfg.languages]));
  define(NP, "webdriver", () => false);
  if (cfg.userAgentData) {
    const uad = cfg.userAgentData;
    const brands = Object.freeze(uad.brands.map((b) => Object.freeze({ brand: b.brand, version: b.version })));
    const full = Object.freeze(uad.fullVersionList.map((b) => Object.freeze({ brand: b.brand, version: b.version })));
    const data = {
      get brands() { return brands; },
      get mobile() { return Boolean(uad.mobile); },
      get platform() { return uad.platform || ""; },
      getHighEntropyValues(hints) {
        const out = { brands, mobile: Boolean(uad.mobile), platform: uad.platform || "" };
        const want = Array.isArray(hints) ? hints : [];
        if (want.includes("platformVersion") && uad.platformVersion !== undefined) out.platformVersion = uad.platformVersion;
        if (want.includes("architecture") && uad.architecture !== undefined) out.architecture = uad.architecture;
        if (want.includes("bitness") && uad.bitness !== undefined) out.bitness = uad.bitness;
        if (want.includes("model") && uad.model !== undefined) out.model = uad.model;
        if (want.includes("fullVersionList")) out.fullVersionList = full;
        if (want.includes("uaFullVersion") && full.length) out.uaFullVersion = full[0].version;
        return Promise.resolve(out);
      },
      toJSON() { return { brands, mobile: Boolean(uad.mobile), platform: uad.platform || "" }; },
    };
    define(NP, "userAgentData", () => data);
  }
  const SP = Screen.prototype;
  if (cfg.screen) {
    define(SP, "width", () => cfg.screen.width);
    define(SP, "height", () => cfg.screen.height);
    define(SP, "availWidth", () => cfg.screen.availWidth);
    define(SP, "availHeight", () => cfg.screen.availHeight);
    define(SP, "colorDepth", () => cfg.screen.colorDepth);
    define(SP, "pixelDepth", () => cfg.screen.pixelDepth);
  }
  const patchGL = (proto) => {
    if (!proto || !proto.getParameter) return;
    const orig = proto.getParameter;
    proto.getParameter = function (p) {
      if (p === 0x1F00 || p === 0x9245) return cfg.webglVendor;
      if (p === 0x1F01 || p === 0x9246) return cfg.webglRenderer;
      return orig.apply(this, arguments);
    };
  };
  if (typeof WebGLRenderingContext !== "undefined") patchGL(WebGLRenderingContext.prototype);
  if (typeof WebGL2RenderingContext !== "undefined") patchGL(WebGL2RenderingContext.prototype);
  if (cfg.timezone && typeof Intl !== "undefined" && Intl.DateTimeFormat) {
    const orig = Intl.DateTimeFormat.prototype.resolvedOptions;
    Intl.DateTimeFormat.prototype.resolvedOptions = function () {
      const o = orig.call(this);
      try { o.timeZone = cfg.timezone; } catch (e) {}
      return o;
    };
  }
})();
`
}

func trimNewline(s string) string {
	return strings.TrimRight(s, "\r\n")
}

var _ = fmt.Sprintf
