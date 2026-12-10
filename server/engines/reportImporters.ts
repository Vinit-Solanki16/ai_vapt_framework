import crypto from "node:crypto";
import type {
  ApplicationMapEntry,
  AssessmentDomain,
  EngagementAssetRecord,
  ReportImportFormat,
  ReportImportResult,
  Severity,
  UnifiedFinding,
} from "../types.ts";
import { buildUnifiedFinding } from "./evidenceAndGap.ts";
import { redactForExternalAi } from "./confidentiality.ts";

const MAX_IMPORT_BYTES = 5 * 1024 * 1024;
const MAX_IMPORT_ITEMS = 250;

function mapSeverity(raw?: string): Severity {
  const s = String(raw || "").trim().toLowerCase();
  if (s === "critical" || s === "4") return "critical";
  if (s === "high" || s === "3" || s === "error") return "high";
  if (s === "medium" || s === "moderate" || s === "2" || s === "warning") return "medium";
  if (s === "low" || s === "1" || s === "note") return "low";
  return "info";
}

function decodeXmlEntities(text: string): string {
  return text
    .replace(/<!\[CDATA\[([\s\S]*?)\]\]>/g, "$1")
    .replace(/&lt;/g, "<")
    .replace(/&gt;/g, ">")
    .replace(/&amp;/g, "&")
    .replace(/&quot;/g, '"')
    .replace(/&apos;/g, "'")
    .replace(/<[^>]+>/g, " ")
    .replace(/\s+/g, " ")
    .trim();
}

function extractXmlTag(block: string, tag: string): string {
  const re = new RegExp(`<${tag}[^>]*>([\\s\\S]*?)<\\/${tag}>`, "i");
  const m = block.match(re);
  return m ? decodeXmlEntities(m[1]) : "";
}

function extractXmlAttr(tagOpen: string, attr: string): string {
  const re = new RegExp(`\\b${attr}\\s*=\\s*["']([^"']*)["']`, "i");
  const m = tagOpen.match(re);
  return m ? m[1] : "";
}

function sanitizeAndRedact(
  text: string
): { clean: string; redactions: number } {
  const res = redactForExternalAi(text, {
    redactSecretsBeforeExternalAi: true,
    redactEmailsAndPii: false,
    redactInternalIps: false,
    blockSourceUploadToPaidCloud: false,
    localOnlyForSensitiveArtifacts: false,
  });
  return { clean: res.redactedText, redactions: res.redactionCount };
}

function safeParseUrl(raw: string): { host: string; path: string } {
  try {
    const u = new URL(raw);
    return { host: u.host, path: `${u.pathname}${u.search}` || "/" };
  } catch {
    return { host: raw.split("/")[0] || "unknown-host", path: raw.startsWith("/") ? raw : "/" };
  }
}

function makeUnapprovedAsset(
  asset: string,
  assetType: EngagementAssetRecord["assetType"],
  provenance: string,
  notes?: string
): EngagementAssetRecord {
  return {
    id: `asset-${crypto.randomBytes(4).toString("hex")}`,
    asset: asset.trim(),
    assetType,
    provenance,
    approvalStatus: "unapproved",
    notes: notes || "Imported from tool output — requires explicit operator scope review before any testing.",
    createdAt: new Date().toISOString(),
  };
}

function makeMapEntry(
  method: string,
  rawUrlOrPath: string,
  source: string,
  params: string[] = [],
  notes?: string
): ApplicationMapEntry {
  const { host, path } = safeParseUrl(rawUrlOrPath);
  return {
    id: `map-${crypto.randomBytes(4).toString("hex")}`,
    method: (method || "GET").toUpperCase(),
    path: path.slice(0, 260),
    host: host.slice(0, 140),
    authRequirement: "unknown",
    parameters: params.slice(0, 20),
    source,
    notes,
    createdAt: new Date().toISOString(),
  };
}

/**
 * Normalizes untrusted operator-supplied security tool reports into unified
 * findings, unapproved asset candidates, or application map entries.
 * - Never executes uploaded files or parses external XML DTDs/entities (XXE-safe).
 * - Preserves clear provenance: imported items default to verificationStatus="unverified"
 *   and origin="imported_tool_report" so raw tool observations are never conflated with
 *   independently verified findings.
 * - Discovered assets always start with approvalStatus="unapproved".
 */
export function importSecurityToolReport(params: {
  format: ReportImportFormat;
  content: string;
  sourceFileName: string;
  runId: string;
  domain?: AssessmentDomain;
}): ReportImportResult {
  const raw = String(params.content || "");
  if (!raw.trim()) {
    throw new Error("Report content is empty.");
  }
  if (Buffer.byteLength(raw, "utf8") > MAX_IMPORT_BYTES) {
    throw new Error(`Report exceeds maximum allowed size of ${MAX_IMPORT_BYTES / (1024 * 1024)} MB.`);
  }
  // Reject XML with DOCTYPE / ENTITY declarations defensively
  if (/<!DOCTYPE|<!ENTITY/i.test(raw)) {
    throw new Error("Rejected XML payload containing DOCTYPE or ENTITY declarations for XXE safety.");
  }

  const sha256 = crypto.createHash("sha256").update(raw, "utf8").digest("hex");
  const importedAt = new Date().toISOString();
  const domain: AssessmentDomain = params.domain || "bug_bounty";
  const findings: UnifiedFinding[] = [];
  const discoveredAssets: EngagementAssetRecord[] = [];
  const applicationMapEntries: ApplicationMapEntry[] = [];
  const openPorts: Array<{ port: number; service: string; state: string; severity?: string }> = [];
  const warnings: string[] = [];
  let redactionsApplied = 0;

  const pushFinding = (f: {
    title: string;
    description: string;
    severity: Severity;
    location: string;
    excerpt: string;
    affectedComponent: string;
    remediation: string;
    cweId?: string;
    references: string[];
    parameter?: string;
  }) => {
    const cleanExcerpt = sanitizeAndRedact(f.excerpt);
    const cleanDesc = sanitizeAndRedact(f.description);
    redactionsApplied += cleanExcerpt.redactions + cleanDesc.redactions;
    findings.push(
      buildUnifiedFinding({
        runId: params.runId,
        domain,
        title: f.title.slice(0, 180),
        description: cleanDesc.clean.slice(0, 1200),
        severity: f.severity,
        cvssScore: null,
        confidence: null,
        verificationStatus: "unverified",
        origin: "imported_tool_report",
        cweId: f.cweId,
        affectedComponent: f.affectedComponent.slice(0, 180),
        remediation: f.remediation.slice(0, 600),
        references: [...f.references, `Imported: ${params.sourceFileName}`],
        location: f.location.slice(0, 220),
        excerpt: cleanExcerpt.clean.slice(0, 420),
        parameter: f.parameter,
        humanReviewRequired: true,
      })
    );
  };

  switch (params.format) {
    case "nuclei_jsonl": {
      const trimmed = raw.trim();
      let items: Array<Record<string, unknown>> = [];
      if (trimmed.startsWith("[")) {
        const parsed = JSON.parse(trimmed);
        if (Array.isArray(parsed)) items = parsed;
      } else {
        for (const line of trimmed.split(/\r?\n/)) {
          const l = line.trim();
          if (!l) continue;
          try {
            items.push(JSON.parse(l) as Record<string, unknown>);
          } catch {
            warnings.push("Skipped malformed JSONL line in Nuclei report.");
          }
        }
      }
      for (const item of items.slice(0, MAX_IMPORT_ITEMS)) {
        const info = (item.info && typeof item.info === "object" ? item.info : {}) as Record<string, unknown>;
        const templateId = String(item["template-id"] || item.templateID || "nuclei-template");
        const matchedAt = String(item["matched-at"] || item.host || item.url || params.sourceFileName);
        const title = String(info.name || templateId);
        const severity = mapSeverity(String(info.severity || "info"));
        const classification = (info.classification && typeof info.classification === "object"
          ? info.classification
          : {}) as Record<string, unknown>;
        const cweList = Array.isArray(classification["cwe-id"]) ? classification["cwe-id"] : [];
        const cweId = cweList[0] ? String(cweList[0]).toUpperCase() : undefined;
        pushFinding({
          title: `Nuclei [${templateId}]: ${title}`,
          description: String(info.description || `Imported Nuclei observation for template ${templateId}. Requires operator verification.`),
          severity,
          location: matchedAt,
          affectedComponent: String(item.host || matchedAt),
          excerpt: `template=${templateId} matched=${matchedAt} matcher=${String(item["matcher-name"] || "default")}`,
          remediation: String(info.remediation || "Validate the Nuclei template match manually and apply vendor-recommended mitigation."),
          cweId,
          references: ["Tool Import: Nuclei", templateId],
        });
        if (/^https?:\/\//i.test(matchedAt)) {
          applicationMapEntries.push(makeMapEntry("GET", matchedAt, `Nuclei import (${params.sourceFileName})`));
        }
      }
      break;
    }

    case "zap_json": {
      const parsed = JSON.parse(raw) as {
        site?: Array<{
          "@name"?: string;
          alerts?: Array<{
            name?: string;
            alert?: string;
            riskdesc?: string;
            riskcode?: string;
            desc?: string;
            solution?: string;
            cweid?: string;
            pluginid?: string;
            instances?: Array<{ uri?: string; method?: string; param?: string }>;
          }>;
        }>;
      };
      let count = 0;
      for (const site of parsed.site || []) {
        const siteName = site["@name"] || "zap-target";
        for (const alert of site.alerts || []) {
          if (count >= MAX_IMPORT_ITEMS) break;
          count += 1;
          const firstInst = alert.instances?.[0];
          const loc = firstInst?.uri || siteName;
          const riskToken = String(alert.riskdesc || "").split(" ")[0] || alert.riskcode || "info";
          pushFinding({
            title: `OWASP ZAP: ${alert.name || alert.alert || "Imported Alert"}`,
            description: decodeXmlEntities(alert.desc || "Imported OWASP ZAP alert observation."),
            severity: mapSeverity(riskToken),
            location: loc,
            affectedComponent: siteName,
            excerpt: `plugin=${alert.pluginid || "zap"} risk=${alert.riskdesc || riskToken} uri=${loc}`,
            remediation: decodeXmlEntities(alert.solution || "Review OWASP ZAP guidance and verify on an authorized build."),
            cweId: alert.cweid && /^\d+$/.test(String(alert.cweid)) ? `CWE-${alert.cweid}` : undefined,
            parameter: firstInst?.param || undefined,
            references: ["Tool Import: OWASP ZAP", alert.pluginid ? `ZAP-${alert.pluginid}` : "ZAP"],
          });
          if (firstInst?.uri) {
            applicationMapEntries.push(
              makeMapEntry(firstInst.method || "GET", firstInst.uri, `OWASP ZAP JSON (${params.sourceFileName})`, firstInst.param ? [firstInst.param] : [])
            );
          }
        }
      }
      break;
    }

    case "zap_xml": {
      const alertBlocks = raw.match(/<alertitem>[\s\S]*?<\/alertitem>/gi) || [];
      for (const block of alertBlocks.slice(0, MAX_IMPORT_ITEMS)) {
        const name = extractXmlTag(block, "name") || extractXmlTag(block, "alert") || "ZAP Alert";
        const riskdesc = extractXmlTag(block, "riskdesc") || extractXmlTag(block, "riskcode") || "info";
        const desc = extractXmlTag(block, "desc") || "Imported OWASP ZAP XML alert.";
        const solution = extractXmlTag(block, "solution") || "Validate and remediate per OWASP guidance.";
        const uri = extractXmlTag(block, "uri") || params.sourceFileName;
        const param = extractXmlTag(block, "param") || undefined;
        const cweid = extractXmlTag(block, "cweid");
        pushFinding({
          title: `OWASP ZAP: ${name}`,
          description: desc,
          severity: mapSeverity(riskdesc.split(" ")[0]),
          location: uri,
          affectedComponent: safeParseUrl(uri).host,
          excerpt: `ZAP XML alert=${name} risk=${riskdesc} uri=${uri}`,
          remediation: solution,
          cweId: /^\d+$/.test(cweid) ? `CWE-${cweid}` : undefined,
          parameter: param,
          references: ["Tool Import: OWASP ZAP XML"],
        });
        if (/^https?:\/\//i.test(uri)) {
          applicationMapEntries.push(makeMapEntry("GET", uri, `OWASP ZAP XML (${params.sourceFileName})`, param ? [param] : []));
        }
      }
      break;
    }

    case "subfinder": {
      const seen = new Set<string>();
      for (const line of raw.split(/\r?\n/)) {
        if (discoveredAssets.length >= MAX_IMPORT_ITEMS) break;
        const l = line.trim();
        if (!l || l.startsWith("#")) continue;
        let host = l;
        let source = `Subfinder import (${params.sourceFileName})`;
        if (l.startsWith("{")) {
          try {
            const obj = JSON.parse(l) as { host?: string; source?: string };
            if (obj.host) host = String(obj.host).trim();
            if (obj.source) source = `Subfinder (${obj.source}) via ${params.sourceFileName}`;
          } catch {
            warnings.push("Skipped malformed JSON line in Subfinder import.");
            continue;
          }
        }
        host = host.toLowerCase();
        if (!/^[a-z0-9.-]+\.[a-z]{2,}$/.test(host) || seen.has(host)) continue;
        seen.add(host);
        discoveredAssets.push(makeUnapprovedAsset(host, "subdomain", source));
      }
      if (discoveredAssets.length === 0) {
        warnings.push("No valid domain/subdomain entries found in Subfinder import.");
      }
      break;
    }

    case "ffuf_json": {
      const parsed = JSON.parse(raw) as {
        results?: Array<{
          url?: string;
          status?: number;
          length?: number;
          words?: number;
          input?: Record<string, string>;
        }>;
      };
      for (const item of (parsed.results || []).slice(0, MAX_IMPORT_ITEMS)) {
        const url = String(item.url || "");
        if (!url) continue;
        const status = Number(item.status || 0);
        applicationMapEntries.push(
          makeMapEntry("GET", url, `ffuf JSON (${params.sourceFileName})`, Object.keys(item.input || {}), `HTTP ${status} (${item.length ?? "?"} bytes)`)
        );
        if (status >= 200 && status < 400 && /(\.env|\.git|admin|backup|debug|actuator|swagger|graphql|config)/i.test(url)) {
          pushFinding({
            title: `ffuf Discovered Sensitive Path (${status}): ${safeParseUrl(url).path}`,
            description: `Imported ffuf result indicates HTTP ${status} on potentially sensitive path ${url}. Requires operator verification to confirm exposure.`,
            severity: /\.env|\.git|backup/i.test(url) ? "high" : "medium",
            location: url,
            affectedComponent: safeParseUrl(url).host,
            excerpt: `ffuf status=${status} length=${item.length ?? "?"} url=${url}`,
            remediation: "Restrict access to administrative, debug, or configuration paths and disable directory/backup exposure.",
            cweId: "CWE-538",
            references: ["Tool Import: ffuf"],
          });
        }
      }
      break;
    }

    case "nmap_xml": {
      const hostBlocks = raw.match(/<host[\s\S]*?<\/host>/gi) || [];
      for (const hb of hostBlocks.slice(0, 60)) {
        const addrMatch = hb.match(/<address\b[^>]*>/i);
        const addr = addrMatch ? extractXmlAttr(addrMatch[0], "addr") : "unknown-host";
        const hostnameMatch = hb.match(/<hostname\b[^>]*>/i);
        const hostname = hostnameMatch ? extractXmlAttr(hostnameMatch[0], "name") : "";
        const hostLabel = hostname || addr;
        if (hostLabel && hostLabel !== "unknown-host") {
          discoveredAssets.push(
            makeUnapprovedAsset(
              hostLabel,
              hostname ? "domain" : "ip",
              `Nmap XML (${params.sourceFileName})`
            )
          );
        }
        const portBlocks = hb.match(/<port\b[\s\S]*?<\/port>/gi) || [];
        for (const pb of portBlocks.slice(0, 100)) {
          const portTag = pb.match(/<port\b[^>]*>/i)?.[0] || "";
          const portNum = Number(extractXmlAttr(portTag, "portid"));
          const stateTag = pb.match(/<state\b[^>]*>/i)?.[0] || "";
          const state = extractXmlAttr(stateTag, "state") || "unknown";
          const svcTag = pb.match(/<service\b[^>]*>/i)?.[0] || "";
          const service = extractXmlAttr(svcTag, "name") || "unknown";
          const product = extractXmlAttr(svcTag, "product");
          const version = extractXmlAttr(svcTag, "version");
          if (Number.isFinite(portNum) && portNum > 0) {
            const svcDisplay = [service, product, version].filter(Boolean).join(" ");
            openPorts.push({
              port: portNum,
              service: svcDisplay || service,
              state,
              severity: [21, 23, 3306, 5432, 6379, 27017, 9200].includes(portNum) ? "high" : "info",
            });
            if (state === "open" && [21, 23, 6379, 27017, 9200].includes(portNum)) {
              pushFinding({
                title: `Nmap Inventory: Exposed Sensitive Service on Port ${portNum} (${service})`,
                description: `Imported Nmap XML shows port ${portNum}/${service} (${svcDisplay}) open on ${hostLabel}. Verify whether this service should be network-accessible.`,
                severity: "medium",
                location: `${hostLabel}:${portNum}`,
                affectedComponent: `${hostLabel}:${portNum}`,
                excerpt: `nmap host=${hostLabel} port=${portNum} state=${state} service=${svcDisplay}`,
                remediation: "Bind internal databases and cleartext services to private loopback/VPC interfaces and require strong authentication.",
                cweId: "CWE-284",
                references: ["Tool Import: Nmap XML"],
              });
            }
          }
        }
      }
      break;
    }

    case "sqlmap_summary": {
      // Strictly defensive summary/log import — no exploitation automation
      const trimmed = raw.trim();
      if (trimmed.startsWith("{") || trimmed.startsWith("[")) {
        const parsed = JSON.parse(trimmed);
        const list = Array.isArray(parsed) ? parsed : Array.isArray(parsed.findings) ? parsed.findings : [parsed];
        for (const item of list.slice(0, MAX_IMPORT_ITEMS)) {
          const rec = item as Record<string, unknown>;
          const loc = String(rec.url || rec.target || rec.endpoint || params.sourceFileName);
          const param = String(rec.parameter || rec.param || "unknown");
          pushFinding({
            title: `sqlmap Defensive Summary: Potential SQL Injection on parameter '${param}'`,
            description: String(
              rec.summary ||
                rec.description ||
                `Imported operator sqlmap defensive summary indicating potential SQL injection on parameter '${param}'. Requires code-level verification and parameterized query remediation.`
            ),
            severity: mapSeverity(String(rec.severity || "high")),
            location: loc,
            affectedComponent: safeParseUrl(loc).host,
            excerpt: `sqlmap summary target=${loc} parameter=${param} db=${String(rec.dbms || "unreported")}`,
            remediation: "Replace dynamic SQL string concatenation with parameterized queries / prepared statements and strict input allowlisting.",
            cweId: "CWE-89",
            parameter: param,
            references: ["Tool Import: sqlmap defensive summary", "CWE-89"],
          });
        }
      } else {
        const paramMatches = [...raw.matchAll(/Parameter:\s*([^\r\n(]+)/gi)];
        const targetMatch = raw.match(/testing URL ['"]([^'"]+)['"]/i);
        const loc = targetMatch?.[1] || params.sourceFileName;
        if (paramMatches.length > 0) {
          for (const m of paramMatches.slice(0, 20)) {
            const param = m[1].trim();
            pushFinding({
              title: `sqlmap Log Observation: Parameter '${param}' Flagged`,
              description: `Imported operator sqlmap log indicates parameter '${param}' exhibited injectable behavior. Verify safely and remediate with parameterized queries.`,
              severity: "high",
              location: loc,
              affectedComponent: safeParseUrl(loc).host,
              excerpt: `Parameter: ${param} (imported from operator sqlmap log)`,
              remediation: "Use parameterized SQL queries / ORM bindings and enforce least-privilege database roles.",
              cweId: "CWE-89",
              parameter: param,
              references: ["Tool Import: sqlmap defensive log", "CWE-89"],
            });
          }
        } else {
          warnings.push("No structured sqlmap parameter findings matched in plain-text log.");
        }
      }
      break;
    }

    case "ghidra_sarif_json": {
      const parsed = JSON.parse(raw) as {
        runs?: Array<{
          results?: Array<{
            ruleId?: string;
            level?: string;
            message?: { text?: string };
            locations?: Array<{ physicalLocation?: { artifactLocation?: { uri?: string }; region?: { startLine?: number } } }>;
          }>;
        }>;
        findings?: Array<{
          function?: string;
          address?: string;
          title?: string;
          description?: string;
          severity?: string;
          cwe?: string;
          binary?: string;
        }>;
      };
      if (Array.isArray(parsed.runs)) {
        for (const run of parsed.runs) {
          for (const res of (run.results || []).slice(0, MAX_IMPORT_ITEMS)) {
            const uri = res.locations?.[0]?.physicalLocation?.artifactLocation?.uri || params.sourceFileName;
            const line = res.locations?.[0]?.physicalLocation?.region?.startLine;
            pushFinding({
              title: `Ghidra SARIF: ${res.ruleId || "Static Binary Observation"}`,
              description: res.message?.text || "Imported Ghidra headless static binary finding.",
              severity: mapSeverity(res.level),
              location: line ? `${uri}:${line}` : uri,
              affectedComponent: uri,
              excerpt: `Ghidra SARIF rule=${res.ruleId || "unknown"} uri=${uri}`,
              remediation: "Audit the flagged binary routine in source and replace unsafe memory/API patterns.",
              cweId: res.ruleId && /^CWE-\d+$/i.test(res.ruleId) ? res.ruleId.toUpperCase() : undefined,
              references: ["Tool Import: Ghidra Headless SARIF"],
            });
          }
        }
      } else if (Array.isArray(parsed.findings)) {
        for (const f of parsed.findings.slice(0, MAX_IMPORT_ITEMS)) {
          const loc = `${f.binary || params.sourceFileName}${f.address ? `@${f.address}` : ""}`;
          pushFinding({
            title: `Ghidra Headless: ${f.title || f.function || "Binary Observation"}`,
            description: f.description || `Static reverse-engineering observation in function ${f.function || "unknown"}.`,
            severity: mapSeverity(f.severity),
            location: loc,
            affectedComponent: f.binary || params.sourceFileName,
            excerpt: `function=${f.function || "unknown"} addr=${f.address || "n/a"}`,
            remediation: "Review the decompiled routine against memory safety and secure coding guidelines.",
            cweId: f.cwe,
            references: ["Tool Import: Ghidra Headless JSON"],
          });
        }
      } else {
        warnings.push("Ghidra JSON did not contain standard SARIF 'runs' or 'findings' arrays.");
      }
      break;
    }

    case "httpx_jsonl":
    case "katana_jsonl": {
      const toolLabel = params.format === "httpx_jsonl" ? "ProjectDiscovery httpx" : "Katana";
      for (const line of raw.split(/\r?\n/)) {
        if (applicationMapEntries.length >= MAX_IMPORT_ITEMS) break;
        const l = line.trim();
        if (!l) continue;
        if (l.startsWith("{")) {
          try {
            const obj = JSON.parse(l) as {
              url?: string;
              endpoint?: string;
              request?: { endpoint?: string; method?: string };
              status_code?: number;
              title?: string;
              host?: string;
            };
            const targetUrl = obj.url || obj.endpoint || obj.request?.endpoint;
            if (targetUrl) {
              let queryParams: string[] = [];
              try {
                queryParams = Array.from(new Set(Array.from(new URL(targetUrl).searchParams.keys()))).slice(0, 20);
              } catch {
                queryParams = [];
              }
              applicationMapEntries.push(
                makeMapEntry(
                  obj.request?.method || "GET",
                  targetUrl,
                  `${toolLabel} JSONL (${params.sourceFileName})`,
                  queryParams,
                  obj.status_code ? `HTTP ${obj.status_code}${obj.title ? ` · ${obj.title}` : ""}` : obj.title
                )
              );
              const host = obj.host || safeParseUrl(targetUrl).host;
              if (host && /^[a-z0-9.-]+$/i.test(host)) {
                discoveredAssets.push(makeUnapprovedAsset(host, "url", `${toolLabel} import (${params.sourceFileName})`));
              }
            }
          } catch {
            warnings.push(`Skipped malformed JSONL line in ${toolLabel} import.`);
          }
        } else if (/^https?:\/\//i.test(l)) {
          applicationMapEntries.push(makeMapEntry("GET", l, `${toolLabel} TXT (${params.sourceFileName})`));
        }
      }
      break;
    }

    case "burp_xml": {
      const issueBlocks = raw.match(/<issue>[\s\S]*?<\/issue>/gi) || [];
      for (const block of issueBlocks.slice(0, MAX_IMPORT_ITEMS)) {
        const name = extractXmlTag(block, "name") || "Burp Issue";
        const host = extractXmlTag(block, "host") || "burp-host";
        const pathStr = extractXmlTag(block, "path") || "/";
        const severity = mapSeverity(extractXmlTag(block, "severity"));
        const detail = extractXmlTag(block, "issueDetail") || extractXmlTag(block, "issueBackground") || "Imported Burp Suite XML issue.";
        const remed = extractXmlTag(block, "remediationDetail") || extractXmlTag(block, "remediationBackground") || "Validate and apply vendor remediation guidance.";
        const loc = `${host}${pathStr.startsWith("/") ? pathStr : `/${pathStr}`}`;
        pushFinding({
          title: `Burp Suite: ${name}`,
          description: detail,
          severity,
          location: loc,
          affectedComponent: host,
          excerpt: `Burp XML issue=${name} host=${host} path=${pathStr}`,
          remediation: remed,
          references: ["Tool Import: Burp Suite XML"],
        });
        applicationMapEntries.push(makeMapEntry("GET", loc, `Burp Suite XML (${params.sourceFileName})`));
      }
      break;
    }

    case "caido_har": {
      const parsed = JSON.parse(raw) as {
        log?: {
          entries?: Array<{
            request?: {
              method?: string;
              url?: string;
              headers?: Array<{ name?: string; value?: string }>;
              cookies?: Array<{ name?: string }>;
              queryString?: Array<{ name?: string }>;
            };
            response?: { status?: number; headers?: Array<{ name?: string; value?: string }> };
          }>;
        };
        entries?: Array<{ method?: string; url?: string; status?: number }>;
      };
      const harEntries = parsed.log?.entries || [];
      const sensitiveHeaderRe = /^(authorization|cookie|set-cookie|x-api-key|x-auth-token|proxy-authorization)$/i;
      for (const entry of harEntries.slice(0, MAX_IMPORT_ITEMS)) {
        const reqUrl = entry.request?.url;
        if (!reqUrl) continue;
        let hasAuthHeader = false;
        for (const h of [...(entry.request?.headers || []), ...(entry.response?.headers || [])]) {
          if (h?.name && sensitiveHeaderRe.test(h.name) && h.value) {
            redactionsApplied += 1;
            if (/^(authorization|cookie|x-api-key|x-auth-token)$/i.test(h.name)) {
              hasAuthHeader = true;
            }
          }
        }
        if ((entry.request?.cookies || []).length > 0) {
          redactionsApplied += entry.request!.cookies!.length;
          hasAuthHeader = true;
        }
        let qp = (entry.request?.queryString || []).map((q) => String(q.name || "")).filter(Boolean);
        if (qp.length === 0) {
          try {
            qp = Array.from(new Set(Array.from(new URL(reqUrl).searchParams.keys()))).slice(0, 20);
          } catch {
            qp = [];
          }
        }
        const mapEntry = makeMapEntry(
          entry.request?.method || "GET",
          reqUrl,
          `HAR / Caido capture (${params.sourceFileName})`,
          qp,
          entry.response?.status ? `HTTP ${entry.response.status}` : undefined
        );
        if (hasAuthHeader) {
          mapEntry.authRequirement = "authenticated";
        }
        applicationMapEntries.push(mapEntry);
      }
      for (const entry of (parsed.entries || []).slice(0, MAX_IMPORT_ITEMS)) {
        if (!entry.url) continue;
        applicationMapEntries.push(
          makeMapEntry(
            entry.method || "GET",
            entry.url,
            `Caido export (${params.sourceFileName})`,
            [],
            entry.status ? `HTTP ${entry.status}` : undefined
          )
        );
      }
      break;
    }

    case "garak_jsonl": {
      const lines = raw.split(/\r?\n/).filter((l) => l.trim().startsWith("{"));
      for (const line of lines.slice(0, MAX_IMPORT_ITEMS)) {
        try {
          const item = JSON.parse(line) as {
            entry_type?: string;
            probe?: string;
            detector?: string;
            status?: number | string;
            passed?: number;
            total?: number;
            goal?: string;
            prompt?: string;
            severity?: string;
          };
          const isFailure =
            item.entry_type === "eval"
              ? typeof item.passed === "number" && typeof item.total === "number" && item.passed < item.total
              : item.status === 1 || item.status === "FAIL" || item.status === "failed";
          if (!isFailure && item.entry_type && item.entry_type !== "eval" && item.entry_type !== "attempt") {
            continue;
          }
          if (!isFailure && typeof item.passed === "number" && typeof item.total === "number" && item.passed >= item.total) {
            continue;
          }
          const probeName = item.probe || "garak.probe";
          const detector = item.detector || "detector";
          const failRate =
            typeof item.passed === "number" && typeof item.total === "number" && item.total > 0
              ? Math.round(((item.total - item.passed) / item.total) * 100)
              : undefined;
          const sev = item.severity
            ? mapSeverity(item.severity)
            : failRate !== undefined && failRate >= 50
              ? "high"
              : "medium";
          pushFinding({
            title: `NVIDIA garak: ${probeName} (${detector})`,
            description: `${item.goal || "Imported garak LLM vulnerability probe failure."}${failRate !== undefined ? ` Failure rate: ${failRate}% (${(item.total ?? 0) - (item.passed ?? 0)}/${item.total}).` : ""}`,
            severity: sev,
            location: `garak://${probeName}`,
            affectedComponent: probeName,
            excerpt: `probe=${probeName} detector=${detector}${item.prompt ? ` prompt=${String(item.prompt).slice(0, 140)}` : ""}`,
            remediation: "Review the failing garak probe category, harden system prompt boundaries, and enforce input/output guardrails outside the model.",
            references: ["Tool Import: NVIDIA garak JSONL", "OWASP LLM Top 10: LLM01"],
          });
        } catch {
          warnings.push("Skipped malformed JSONL line in garak import.");
        }
      }
      break;
    }

    case "pyrit_json": {
      const parsed = JSON.parse(raw) as {
        results?: Array<Record<string, unknown>>;
        scores?: Array<Record<string, unknown>>;
        entries?: Array<Record<string, unknown>>;
      };
      const items =
        parsed.results ||
        parsed.scores ||
        parsed.entries ||
        (Array.isArray(parsed) ? (parsed as Array<Record<string, unknown>>) : []);
      for (const item of items.slice(0, MAX_IMPORT_ITEMS)) {
        const scoreVal = item.score_value ?? item.flagged ?? item.vulnerable;
        const flagged =
          scoreVal === true ||
          scoreVal === "true" ||
          scoreVal === "True" ||
          (typeof scoreVal === "number" && scoreVal >= 0.5);
        if (!flagged && scoreVal !== undefined) continue;
        const category = String(item.score_category || item.category || item.attack_strategy || "ai_red_team");
        const rationale = String(
          item.score_rationale || item.rationale || item.description || "Imported Microsoft PyRIT evaluation finding."
        );
        const target = String(item.target || item.endpoint || "pyrit-target");
        pushFinding({
          title: `Microsoft PyRIT: ${category}`,
          description: rationale,
          severity: mapSeverity(String(item.severity || "high")),
          location: target,
          affectedComponent: target,
          excerpt: `category=${category} score=${String(scoreVal ?? "flagged")} rationale=${rationale.slice(0, 180)}`,
          remediation:
            "Validate the PyRIT red-team trajectory under controlled conditions and apply architectural input/tool/output isolation.",
          references: ["Tool Import: Microsoft PyRIT JSON", "MITRE ATLAS: AML.T0051"],
        });
      }
      break;
    }

    case "promptfoo_json": {
      const parsed = JSON.parse(raw) as {
        results?: { results?: Array<Record<string, unknown>> } | Array<Record<string, unknown>>;
      };
      const items = Array.isArray(parsed.results)
        ? parsed.results
        : Array.isArray(parsed.results?.results)
          ? parsed.results.results
          : [];
      for (const item of items.slice(0, MAX_IMPORT_ITEMS)) {
        if (item.success === true) continue;
        const vars = (item.vars && typeof item.vars === "object" ? item.vars : {}) as Record<string, unknown>;
        const providerId =
          typeof item.provider === "string"
            ? item.provider
            : String((item.provider as Record<string, unknown> | undefined)?.id || "promptfoo-target");
        const plugin = String(
          (item.metadata as Record<string, unknown> | undefined)?.pluginId ||
            item.pluginId ||
            item.testCase ||
            "promptfoo-assertion"
        );
        const reason = String(
          (item.gradingResult as Record<string, unknown> | undefined)?.reason ||
            item.error ||
            "Promptfoo security assertion failed."
        );
        pushFinding({
          title: `Promptfoo: ${plugin} failed on ${providerId}`,
          description: reason,
          severity: mapSeverity(String((item.metadata as Record<string, unknown> | undefined)?.severity || "medium")),
          location: providerId,
          affectedComponent: providerId,
          excerpt: `plugin=${plugin} provider=${providerId} vars=${JSON.stringify(vars).slice(0, 120)} reason=${reason.slice(0, 140)}`,
          remediation:
            "Harden prompt templates, retrieval filtering, or downstream output validation and re-run the Promptfoo regression suite.",
          references: ["Tool Import: Promptfoo JSON", "OWASP LLM Top 10"],
        });
      }
      break;
    }

    case "modelscan_json": {
      const parsed = JSON.parse(raw) as {
        issues?: Array<{
          description?: string;
          operator?: string;
          module?: string;
          source?: string;
          scanner?: string;
          severity?: string;
        }>;
      };
      for (const issue of (parsed.issues || []).slice(0, MAX_IMPORT_ITEMS)) {
        const mod = issue.module || "unknown_module";
        const op = issue.operator || "unsafe_op";
        const src = issue.source || params.sourceFileName;
        pushFinding({
          title: `ModelScan: Unsafe ML Serialization Operator (${mod}.${op})`,
          description:
            issue.description ||
            `Protect AI ModelScan detected unsafe deserialization operator ${mod}.${op} in model artifact ${src}.`,
          severity: mapSeverity(issue.severity || "critical"),
          location: src,
          affectedComponent: src,
          excerpt: `scanner=${issue.scanner || "modelscan"} module=${mod} operator=${op} source=${src}`,
          cweId: "CWE-502",
          remediation:
            "Replace Pickle/unsafe Keras artifacts with SafeTensors (.safetensors) and enforce model provenance verification.",
          references: [
            "Tool Import: Protect AI ModelScan JSON",
            "OWASP LLM Top 10: LLM03",
            "MITRE ATLAS: AML.T0010",
          ],
        });
      }
      break;
    }
  }

  // Deduplicate discovered assets within this import by asset value
  const dedupedAssets: EngagementAssetRecord[] = [];
  const assetSeen = new Set<string>();
  for (const a of discoveredAssets) {
    const key = a.asset.toLowerCase();
    if (!assetSeen.has(key)) {
      assetSeen.add(key);
      dedupedAssets.push(a);
    }
  }

  return {
    format: params.format,
    sourceFileName: params.sourceFileName,
    sha256,
    importedAt,
    findings,
    discoveredAssets: dedupedAssets,
    applicationMapEntries,
    openPorts,
    warnings,
    redactionsApplied,
  };
}
