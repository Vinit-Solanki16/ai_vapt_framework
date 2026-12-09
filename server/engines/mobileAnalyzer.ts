import type { ArtifactInputFile, BinaryHardeningSummary, UnifiedFinding } from "../types.ts";
import { analyzeBinaryAndFirmwareArtifacts } from "./binaryAnalyzer.ts";
import { buildUnifiedFinding } from "./evidenceAndGap.ts";
import { safelyExpandArtifacts } from "./sourceAnalyzer.ts";

const DANGEROUS_ANDROID_PERMISSIONS = [
  "android.permission.READ_SMS",
  "android.permission.RECEIVE_SMS",
  "android.permission.SEND_SMS",
  "android.permission.READ_CONTACTS",
  "android.permission.ACCESS_FINE_LOCATION",
  "android.permission.RECORD_AUDIO",
  "android.permission.CAMERA",
  "android.permission.WRITE_EXTERNAL_STORAGE",
  "android.permission.SYSTEM_ALERT_WINDOW",
  "android.permission.REQUEST_INSTALL_PACKAGES",
];

/**
 * Extracts readable UTF-8, ASCII, and UTF-16LE string-pool entries from compiled
 * Android binary AXML (0x00030008) and Apple binary plists (bplist00) without
 * requiring external apktool or plutil binaries.
 */
function extractPrintableMobileText(buf: Buffer): { text: string; isBinaryAxml: boolean; isBinaryPlist: boolean } {
  const isBinaryAxml = buf.length >= 4 && buf[0] === 0x03 && buf[1] === 0x00 && buf[2] === 0x08 && buf[3] === 0x00;
  const isBinaryPlist = buf.length >= 8 && buf.subarray(0, 8).toString("ascii") === "bplist00";

  if (!isBinaryAxml && !isBinaryPlist) {
    return { text: buf.toString("utf8"), isBinaryAxml: false, isBinaryPlist: false };
  }

  const tokens: string[] = [];
  const limit = Math.min(buf.length, 2 * 1024 * 1024);

  // Extract ASCII runs
  let start = -1;
  for (let i = 0; i < limit; i++) {
    const b = buf[i];
    if (b >= 0x20 && b <= 0x7e) {
      if (start === -1) start = i;
    } else if (start !== -1) {
      if (i - start >= 4) tokens.push(buf.subarray(start, i).toString("ascii"));
      start = -1;
    }
  }
  if (start !== -1 && limit - start >= 4) {
    tokens.push(buf.subarray(start, limit).toString("ascii"));
  }

  // Extract UTF-16LE runs (used in Android AXML string pools)
  if (isBinaryAxml) {
    let cur = "";
    for (let i = 0; i + 1 < limit; i += 2) {
      const lo = buf[i];
      const hi = buf[i + 1];
      if (hi === 0 && lo >= 0x20 && lo <= 0x7e) {
        cur += String.fromCharCode(lo);
      } else {
        if (cur.length >= 4) tokens.push(cur);
        cur = "";
      }
    }
    if (cur.length >= 4) tokens.push(cur);
  }

  return { text: tokens.join("\n"), isBinaryAxml, isBinaryPlist };
}

/**
 * Static security assessment engine for Android (APK/ZIP/AndroidManifest.xml/network_security_config/native .so)
 * and iOS (IPA/ZIP/Info.plist/bplist00/entitlements/Swift/ObjC) mobile application artifacts.
 */
export function analyzeMobileArtifacts(
  runId: string,
  rawFiles: ArtifactInputFile[]
): {
  findings: UnifiedFinding[];
  binarySummaries: BinaryHardeningSummary[];
  filesAnalyzed: number;
  bytesAnalyzed: number;
  warnings: string[];
  untestedCategories: string[];
} {
  const { files, warnings } = safelyExpandArtifacts(rawFiles);
  const findings: UnifiedFinding[] = [];
  const binarySummaries: BinaryHardeningSummary[] = [];
  let bytesAnalyzed = 0;

  const isApkUpload = rawFiles.some((f) => f.name.toLowerCase().endsWith(".apk"));
  let sawApkSignatureCert = false;
  const nativeLibs: ArtifactInputFile[] = [];

  for (const file of files) {
    bytesAnalyzed += file.content.length;
    const lowerName = file.name.toLowerCase();

    if (/^meta-inf\/.*\.(?:rsa|dsa|ec|sf)$/i.test(lowerName)) {
      sawApkSignatureCert = true;
    }

    // Collect embedded native Android .so libraries for ELF binary hardening audit
    if (lowerName.endsWith(".so") && file.content.length >= 16) {
      nativeLibs.push(file);
      continue;
    }

    const { text, isBinaryAxml, isBinaryPlist } = extractPrintableMobileText(file.content);

    // 1. Android Manifest & Network Security Config Analysis (supports XML + compiled binary AXML)
    if (lowerName.endsWith("androidmanifest.xml") || lowerName.endsWith(".xml")) {
      if (isBinaryAxml) {
        warnings.push(
          `Decoded compiled binary Android AXML string pool in "${file.name}" natively (boolean attribute values require apktool for full XML reconstruction).`
        );
      }

      if (/android:debuggable\s*=\s*["']true["']/i.test(text) || (isBinaryAxml && /\bdebuggable\b/i.test(text))) {
        findings.push(
          buildUnifiedFinding({
            runId,
            domain: "mobile_app",
            title: isBinaryAxml
              ? "Android Binary Manifest References debuggable Attribute (Verify Release Flag)"
              : "Android Application Built with android:debuggable=true",
            description:
              "Debuggable release builds allow attachment of debuggers and runtime inspection of application memory and private storage.",
            severity: "high",
            cvssScore: 7.8,
            confidence: isBinaryAxml ? 72 : 96,
            verificationStatus: isBinaryAxml ? "potential" : "confirmed",
            origin: "manifest_parser",
            cweId: "CWE-489",
            owaspCategory: "MASVS-RESILIENCE / M8 Security Misconfiguration",
            affectedComponent: file.name,
            remediation: "Set android:debuggable=\"false\" in release build types and verify via CI release gate.",
            location: file.name,
            excerpt: isBinaryAxml ? "Binary AXML string-pool entry: debuggable" : "android:debuggable=\"true\"",
          })
        );
      }

      if (/android:allowBackup\s*=\s*["']true["']/i.test(text) || (isBinaryAxml && /\ballowBackup\b/i.test(text))) {
        findings.push(
          buildUnifiedFinding({
            runId,
            domain: "mobile_app",
            title: "Android Backup Enabled (android:allowBackup)",
            description:
              "Allowing unencrypted ADB/cloud backups can expose local databases, shared preferences, and cached tokens.",
            severity: "medium",
            cvssScore: 5.5,
            confidence: isBinaryAxml ? 70 : 92,
            verificationStatus: isBinaryAxml ? "potential" : "confirmed",
            origin: "manifest_parser",
            cweId: "CWE-530",
            owaspCategory: "MASVS-STORAGE / M9 Insecure Data Storage",
            affectedComponent: file.name,
            remediation: "Set android:allowBackup=\"false\" or define explicit fullBackupContent / dataExtractionRules exclusions.",
            location: file.name,
            excerpt: isBinaryAxml ? "Binary AXML string-pool entry: allowBackup" : "android:allowBackup=\"true\"",
          })
        );
      }

      if (
        /android:usesCleartextTraffic\s*=\s*["']true["']|cleartextTrafficPermitted\s*=\s*["']true["']/i.test(text) ||
        (isBinaryAxml && /\busesCleartextTraffic\b/i.test(text))
      ) {
        findings.push(
          buildUnifiedFinding({
            runId,
            domain: "mobile_app",
            title: "Cleartext HTTP Network Traffic Permitted on Android",
            description:
              "Manifest or network_security_config permits unencrypted HTTP connections, exposing sessions and API payloads to network interception.",
            severity: "high",
            cvssScore: 7.4,
            confidence: isBinaryAxml ? 74 : 95,
            verificationStatus: isBinaryAxml ? "potential" : "confirmed",
            origin: "manifest_parser",
            cweId: "CWE-319",
            owaspCategory: "MASVS-NETWORK / M5 Insecure Communication",
            affectedComponent: file.name,
            remediation: "Set android:usesCleartextTraffic=\"false\" and enforce HTTPS in res/xml/network_security_config.xml.",
            location: file.name,
            excerpt: isBinaryAxml ? "Binary AXML string-pool entry: usesCleartextTraffic" : "usesCleartextTraffic=\"true\"",
          })
        );
      }

      // Network Security Config trusting user-installed CAs
      if (/<certificates\s+[^>]*src\s*=\s*["']user["']/i.test(text)) {
        findings.push(
          buildUnifiedFinding({
            runId,
            domain: "mobile_app",
            title: "Android Network Security Config Trusts User-Installed CA Certificates",
            description:
              "Trusting user-installed CA certificates in production enables trivial HTTPS MITM interception on non-rooted devices.",
            severity: "high",
            cvssScore: 7.4,
            confidence: 95,
            verificationStatus: "confirmed",
            origin: "manifest_parser",
            cweId: "CWE-295",
            owaspCategory: "MASVS-NETWORK / M5 Insecure Communication",
            affectedComponent: file.name,
            remediation: "Remove <certificates src=\"user\"/> from base-config/domain-config in production builds; limit user CA trust to debug-overrides only.",
            location: file.name,
            excerpt: "<certificates src=\"user\"/>",
          })
        );
      }

      const exportedMatches = text.match(/<(?:activity|service|receiver|provider)[^>]*android:exported\s*=\s*["']true["'][^>]*>/gi);
      if (exportedMatches && exportedMatches.length > 0) {
        const unprotected = exportedMatches.filter((tag) => !/android:permission\s*=/i.test(tag));
        if (unprotected.length > 0) {
          findings.push(
            buildUnifiedFinding({
              runId,
              domain: "mobile_app",
              title: `Exported Android Components Without Permission Guard (${unprotected.length})`,
              description:
                "One or more Android components are exported to third-party apps without declaring a required android:permission attribute.",
              severity: "medium",
              cvssScore: 6.4,
              confidence: 82,
              verificationStatus: "potential",
              origin: "manifest_parser",
              cweId: "CWE-926",
              owaspCategory: "MASVS-PLATFORM / M8 Security Misconfiguration",
              affectedComponent: file.name,
              remediation: "Set android:exported=\"false\" unless cross-app IPC is intentionally required, and enforce signature-level permissions.",
              location: file.name,
              excerpt: unprotected[0].slice(0, 240),
            })
          );
        }
      }

      const foundPerms = DANGEROUS_ANDROID_PERMISSIONS.filter((p) => text.includes(p));
      if (foundPerms.length >= 3) {
        findings.push(
          buildUnifiedFinding({
            runId,
            domain: "mobile_app",
            title: `High-Privilege Android Permissions Requested (${foundPerms.length})`,
            description: `Application requests multiple sensitive Android permissions: ${foundPerms.join(", ")}.`,
            severity: "medium",
            cvssScore: 5.0,
            confidence: 90,
            verificationStatus: "informational",
            origin: "manifest_parser",
            cweId: "CWE-250",
            owaspCategory: "MASVS-PLATFORM / M1 Improper Credential/Permission Usage",
            affectedComponent: file.name,
            remediation: "Apply least privilege and remove any permissions not strictly required by core user-facing functionality.",
            location: file.name,
            excerpt: foundPerms.join(", "),
          })
        );
      }
    }

    // 2. iOS Info.plist & Entitlements Analysis (supports XML + binary bplist00)
    if (lowerName.endsWith("info.plist") || lowerName.endsWith(".plist") || lowerName.endsWith(".entitlements")) {
      if (
        /NSAllowsArbitraryLoads[\s\S]{0,80}<true\s*\/>/i.test(text) ||
        (isBinaryPlist && /\bNSAllowsArbitraryLoads\b/i.test(text))
      ) {
        findings.push(
          buildUnifiedFinding({
            runId,
            domain: "mobile_app",
            title: "iOS App Transport Security Disabled (NSAllowsArbitraryLoads)",
            description:
              "Global disabling of App Transport Security allows cleartext HTTP connections and weakens TLS validation across the iOS application.",
            severity: "high",
            cvssScore: 7.4,
            confidence: isBinaryPlist ? 76 : 96,
            verificationStatus: isBinaryPlist ? "potential" : "confirmed",
            origin: "manifest_parser",
            cweId: "CWE-319",
            owaspCategory: "MASVS-NETWORK / M5 Insecure Communication",
            affectedComponent: file.name,
            remediation: "Remove NSAllowsArbitraryLoads=true and use strict HTTPS with scoped NSExceptionDomains only if strictly justified.",
            location: file.name,
            excerpt: isBinaryPlist ? "Binary bplist00 key: NSAllowsArbitraryLoads" : "<key>NSAllowsArbitraryLoads</key><true/>",
          })
        );
      }

      if (
        /get-task-allow[\s\S]{0,60}<true\s*\/>/i.test(text) ||
        (isBinaryPlist && /\bget-task-allow\b/i.test(text))
      ) {
        findings.push(
          buildUnifiedFinding({
            runId,
            domain: "mobile_app",
            title: "iOS Debug Entitlement Enabled (get-task-allow)",
            description: "The get-task-allow entitlement permits debugger attachment and must never be present in production IPA builds.",
            severity: "high",
            cvssScore: 7.2,
            confidence: isBinaryPlist ? 75 : 95,
            verificationStatus: isBinaryPlist ? "potential" : "confirmed",
            origin: "manifest_parser",
            cweId: "CWE-489",
            owaspCategory: "MASVS-RESILIENCE",
            affectedComponent: file.name,
            remediation: "Sign release builds with a distribution provisioning profile where get-task-allow is false.",
            location: file.name,
            excerpt: isBinaryPlist ? "Binary bplist00 key: get-task-allow" : "<key>get-task-allow</key><true/>",
          })
        );
      }

      if (/CFBundleURLSchemes/i.test(text)) {
        findings.push(
          buildUnifiedFinding({
            runId,
            domain: "mobile_app",
            title: "Custom iOS URL Scheme Registered (Deep-Link Validation Review)",
            description:
              "Custom URL schemes can be hijacked by other installed apps on iOS; sensitive OAuth callbacks or state transitions should use Universal Links.",
            severity: "low",
            cvssScore: 4.1,
            confidence: 80,
            verificationStatus: "potential",
            origin: "manifest_parser",
            cweId: "CWE-939",
            owaspCategory: "MASVS-PLATFORM",
            affectedComponent: file.name,
            remediation: "Migrate sensitive deep-link handlers to Apple Universal Links with validated apple-app-site-association files.",
            location: file.name,
            excerpt: "CFBundleURLSchemes declared in Info.plist",
          })
        );
      }
    }

    // 3. Mobile Source / Code Patterns (Kotlin, Java, Swift, Dart, JS)
    if (/\.(kt|java|swift|m|mm|dart|js|ts)$/.test(lowerName)) {
      if (/setJavaScriptEnabled\s*\(\s*true\s*\)|addJavascriptInterface\s*\(|setAllowFileAccessFromFileURLs\s*\(\s*true\s*\)/i.test(text)) {
        findings.push(
          buildUnifiedFinding({
            runId,
            domain: "mobile_app",
            title: "Android WebView JavaScript Bridge / File Access Security Review",
            description:
              "Enabling JavaScript, JavaScriptInterface bridges, or file-URL access inside WebView requires strict origin allowlisting to prevent local file theft or bridge abuse.",
            severity: /setAllowFileAccessFromFileURLs\s*\(\s*true\s*\)/i.test(text) ? "high" : "medium",
            cvssScore: /setAllowFileAccessFromFileURLs\s*\(\s*true\s*\)/i.test(text) ? 7.6 : 6.5,
            confidence: 84,
            verificationStatus: "potential",
            origin: "static_rule",
            cweId: "CWE-749",
            owaspCategory: "MASVS-PLATFORM",
            affectedComponent: file.name,
            remediation: "Disable file access in WebView (setAllowFileAccess(false), setAllowFileAccessFromFileURLs(false)), validate loaded HTTPS origins, and minimize @JavascriptInterface surface.",
            location: file.name,
            excerpt: "WebView JavaScript / file-access API detected",
          })
        );
      }

      if (/onReceivedSslError[\s\S]{0,160}\.proceed\s*\(|TrustAllCerts|ALLOW_ALL_HOSTNAME_VERIFIER|X509TrustManager[\s\S]{0,120}checkServerTrusted\s*\([^)]*\)\s*\{\s*\}/i.test(text)) {
        findings.push(
          buildUnifiedFinding({
            runId,
            domain: "mobile_app",
            title: "Mobile TLS Certificate Validation Bypassed (SSL Error Proceed / Trust-All)",
            description:
              "Application overrides TLS verification by calling handler.proceed() on SSL errors or using an empty TrustManager, enabling transparent MITM attacks.",
            severity: "critical",
            cvssScore: 9.0,
            confidence: 92,
            verificationStatus: "confirmed",
            origin: "static_rule",
            cweId: "CWE-295",
            owaspCategory: "MASVS-NETWORK / M5 Insecure Communication",
            affectedComponent: file.name,
            remediation: "Call handler.cancel() on SSL errors, remove custom Trust-All TrustManagers, and rely on platform TLS verification + certificate pinning.",
            location: file.name,
            excerpt: "SSL error handler.proceed() / TrustAll X509TrustManager detected",
          })
        );
      }

      if (/MODE_WORLD_READABLE|MODE_WORLD_WRITEABLE|kSecAttrAccessibleAlways|UserDefaults\.standard\.set\([^)]*(?:token|password|secret)/i.test(text)) {
        findings.push(
          buildUnifiedFinding({
            runId,
            domain: "mobile_app",
            title: "Insecure Mobile Local Data Storage Pattern",
            description:
              "Sensitive credentials or tokens appear to be stored in world-accessible files, unencrypted UserDefaults, or always-accessible Keychain items.",
            severity: "high",
            cvssScore: 7.5,
            confidence: 86,
            verificationStatus: "confirmed",
            origin: "static_rule",
            cweId: "CWE-312",
            owaspCategory: "MASVS-STORAGE / M9 Insecure Data Storage",
            affectedComponent: file.name,
            remediation: "Use Android EncryptedSharedPreferences / Keystore and iOS Keychain with kSecAttrAccessibleWhenUnlockedThisDeviceOnly.",
            location: file.name,
            excerpt: "Insecure mobile storage API detected in source",
          })
        );
      }
    }
  }

  // 4. APK Signing Presence Audit (when an .apk archive was uploaded)
  if (isApkUpload && !sawApkSignatureCert) {
    const rawApkHasV2Sig = rawFiles.some((f) => f.content.includes(Buffer.from("APK Sig Block 42")));
    if (!rawApkHasV2Sig) {
      findings.push(
        buildUnifiedFinding({
          runId,
          domain: "mobile_app",
          title: "Unsigned Android APK Package (Missing META-INF Signature & APK Sig Block)",
          description:
            "Neither JAR v1 (META-INF/*.RSA|DSA|EC) nor APK Signature Scheme v2/v3 block markers were found in the uploaded APK archive.",
          severity: "medium",
          cvssScore: 5.5,
          confidence: 90,
          verificationStatus: "confirmed",
          origin: "manifest_parser",
          cweId: "CWE-345",
          owaspCategory: "MASVS-RESILIENCE / Software Integrity",
          affectedComponent: rawFiles[0]?.name || "uploaded.apk",
          remediation: "Sign release APKs/AABs with APK Signature Scheme v2/v3 using a protected release keystore.",
          location: rawFiles[0]?.name || "uploaded.apk",
          excerpt: "No META-INF signing cert or APK Sig Block 42 detected",
        })
      );
    }
  }

  // 5. Delegate embedded native .so libraries to ELF Binary Hardening Analyzer
  if (nativeLibs.length > 0) {
    const nativeRes = analyzeBinaryAndFirmwareArtifacts(runId, nativeLibs.slice(0, 12), "mobile_app");
    findings.push(...nativeRes.findings);
    binarySummaries.push(...nativeRes.binarySummaries);
  }

  return {
    findings,
    binarySummaries,
    filesAnalyzed: files.length,
    bytesAnalyzed,
    warnings,
    untestedCategories: [
      "Dynamic runtime hooking / SSL pinning validation (Requires Android Emulator, macOS Xcode Simulator, or authorized test device)",
    ],
  };
}
