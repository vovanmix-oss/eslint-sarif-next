#!/usr/bin/env node

// src/cli.ts
import { createWriteStream, realpathSync } from "node:fs";
import { mkdir, readFile } from "node:fs/promises";
import { dirname, resolve } from "node:path";
import { Writable } from "node:stream";
import { finished } from "node:stream/promises";
import { fileURLToPath, pathToFileURL } from "node:url";

// node_modules/ci-report-kit/dist/fingerprint.js
var FNV_OFFSET_BASIS_64 = 0xcbf29ce484222325n;
var FNV_PRIME_64 = 0x100000001b3n;
var MASK_64 = 0xffffffffffffffffn;
function fnv1a64Hex(input) {
  const bytes = new TextEncoder().encode(input);
  let hash = FNV_OFFSET_BASIS_64;
  for (let i = 0; i < bytes.length; i++) {
    hash ^= BigInt(bytes[i]);
    hash = hash * FNV_PRIME_64 & MASK_64;
  }
  return hash.toString(16).padStart(16, "0");
}
function computeLineFingerprint(input) {
  const opts = typeof input === "string" ? { lineContent: input } : input;
  const canonicalLine = opts.lineContent.trim().replace(/\s+/g, " ");
  const payload = opts.ruleId ? `${opts.ruleId}\0${canonicalLine}` : canonicalLine;
  const scope = opts.scopeIndex ?? 1;
  return `${fnv1a64Hex(payload)}:${scope}`;
}

// node_modules/ci-report-kit/dist/sarif.js
var SARIF_SCHEMA_URL = "https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json";
var VALID_LEVELS = /* @__PURE__ */ new Set(["error", "warning", "note", "none"]);
var VALID_KINDS = /* @__PURE__ */ new Set(["notApplicable", "pass", "fail", "review", "open", "informational"]);
function validateSarifLog(input) {
  const errors = [];
  if (!isPlainObject(input)) {
    return { valid: false, errors: [{ instancePath: "", message: "SARIF log must be a JSON object" }] };
  }
  if (input["version"] !== "2.1.0") {
    errors.push({
      instancePath: "/version",
      message: `Expected SARIF version "2.1.0", received ${JSON.stringify(input["version"])}`
    });
  }
  if (input["$schema"] !== void 0 && typeof input["$schema"] !== "string") {
    errors.push({ instancePath: "/$schema", message: "$schema must be a string URI when present" });
  }
  const runs = input["runs"];
  if (!Array.isArray(runs)) {
    errors.push({ instancePath: "/runs", message: "runs must be an array" });
    return { valid: false, errors };
  }
  runs.forEach((run, runIdx) => {
    const runPath = `/runs/${runIdx}`;
    if (!isPlainObject(run)) {
      errors.push({ instancePath: runPath, message: "Run entry must be an object" });
      return;
    }
    const tool = run["tool"];
    let rulesCount = 0;
    const ruleIds = /* @__PURE__ */ new Map();
    if (!isPlainObject(tool) || !isPlainObject(tool["driver"])) {
      errors.push({ instancePath: `${runPath}/tool/driver`, message: "tool.driver object is required" });
    } else {
      const driver = tool["driver"];
      if (typeof driver["name"] !== "string" || driver["name"].trim().length === 0) {
        errors.push({
          instancePath: `${runPath}/tool/driver/name`,
          message: "tool.driver.name must be a non-empty string"
        });
      }
      if (driver["rules"] !== void 0) {
        if (!Array.isArray(driver["rules"])) {
          errors.push({
            instancePath: `${runPath}/tool/driver/rules`,
            message: "tool.driver.rules must be an array"
          });
        } else {
          rulesCount = driver["rules"].length;
          driver["rules"].forEach((rule, rIdx) => {
            const rulePath = `${runPath}/tool/driver/rules/${rIdx}`;
            if (!isPlainObject(rule) || typeof rule["id"] !== "string" || rule["id"].trim().length === 0) {
              errors.push({ instancePath: `${rulePath}/id`, message: "Rule descriptor requires a non-empty string id" });
              return;
            }
            if (ruleIds.has(rule["id"])) {
              errors.push({
                instancePath: `${rulePath}/id`,
                message: `Duplicate rule id "${rule["id"]}" in tool.driver.rules`
              });
            } else {
              ruleIds.set(rule["id"], rIdx);
            }
          });
        }
      }
    }
    const artifacts = run["artifacts"];
    let artifactsList;
    if (artifacts !== void 0) {
      if (!Array.isArray(artifacts)) {
        errors.push({ instancePath: `${runPath}/artifacts`, message: "artifacts must be an array when present" });
      } else {
        artifactsList = artifacts;
        artifacts.forEach((artItem, aIdx) => {
          const artPath = `${runPath}/artifacts/${aIdx}`;
          if (!isPlainObject(artItem)) {
            errors.push({ instancePath: artPath, message: "artifact must be an object" });
            return;
          }
          const loc = artItem["location"];
          if (loc !== void 0) {
            if (!isPlainObject(loc)) {
              errors.push({ instancePath: `${artPath}/location`, message: "artifact.location must be an object" });
            } else if (loc["uri"] !== void 0 && (typeof loc["uri"] !== "string" || loc["uri"].trim().length === 0)) {
              errors.push({ instancePath: `${artPath}/location/uri`, message: "artifact.location.uri must be a non-empty string when present" });
            }
          }
        });
      }
    }
    const results = run["results"];
    if (!Array.isArray(results)) {
      errors.push({ instancePath: `${runPath}/results`, message: "results must be an array" });
      return;
    }
    results.forEach((res, resIdx) => {
      const resPath = `${runPath}/results/${resIdx}`;
      if (!isPlainObject(res)) {
        errors.push({ instancePath: resPath, message: "Result must be an object" });
        return;
      }
      if (res["ruleId"] !== void 0) {
        if (typeof res["ruleId"] !== "string" || res["ruleId"].trim().length === 0) {
          errors.push({ instancePath: `${resPath}/ruleId`, message: "ruleId must be a non-empty string when present" });
        }
      } else if (res["ruleIndex"] === void 0) {
        errors.push({
          instancePath: `${resPath}/ruleId`,
          message: "Result must specify at least ruleId or ruleIndex"
        });
      }
      if (res["ruleIndex"] !== void 0) {
        const ri = res["ruleIndex"];
        if (typeof ri !== "number" || !Number.isInteger(ri) || ri < 0 || ri >= rulesCount) {
          errors.push({
            instancePath: `${resPath}/ruleIndex`,
            message: `ruleIndex ${String(ri)} is out of bounds for rules array of length ${rulesCount}`
          });
        } else if (typeof res["ruleId"] === "string" && ruleIds.has(res["ruleId"])) {
          const expectedIdx = ruleIds.get(res["ruleId"]);
          if (expectedIdx !== ri) {
            errors.push({
              instancePath: `${resPath}/ruleIndex`,
              message: `ruleIndex ${ri} does not match rule "${res["ruleId"]}" at index ${expectedIdx}`
            });
          }
        }
      }
      if (res["level"] !== void 0 && (typeof res["level"] !== "string" || !VALID_LEVELS.has(res["level"]))) {
        errors.push({
          instancePath: `${resPath}/level`,
          message: `Invalid SARIF level ${JSON.stringify(res["level"])}`
        });
      }
      if (res["kind"] !== void 0 && (typeof res["kind"] !== "string" || !VALID_KINDS.has(res["kind"]))) {
        errors.push({
          instancePath: `${resPath}/kind`,
          message: `Invalid SARIF kind ${JSON.stringify(res["kind"])}`
        });
      }
      if (!isPlainObject(res["message"]) || typeof res["message"]["text"] !== "string" && typeof res["message"]["id"] !== "string") {
        errors.push({
          instancePath: `${resPath}/message/text`,
          message: "message must specify a string message.text or message.id"
        });
      }
      if (res["locations"] !== void 0) {
        if (!Array.isArray(res["locations"])) {
          errors.push({ instancePath: `${resPath}/locations`, message: "locations must be an array" });
        } else {
          res["locations"].forEach((loc, locIdx) => {
            const locPath = `${resPath}/locations/${locIdx}`;
            if (!isPlainObject(loc)) {
              errors.push({ instancePath: locPath, message: "Location must be an object" });
              return;
            }
            const phys = loc["physicalLocation"];
            if (phys !== void 0) {
              if (!isPlainObject(phys)) {
                errors.push({ instancePath: `${locPath}/physicalLocation`, message: "physicalLocation must be an object" });
                return;
              }
              const art = phys["artifactLocation"];
              if (art === void 0 && isPlainObject(phys["address"])) {
              } else if (!isPlainObject(art)) {
                errors.push({
                  instancePath: `${locPath}/physicalLocation/artifactLocation`,
                  message: "artifactLocation must be an object"
                });
              } else {
                const hasUri = art["uri"] !== void 0;
                const hasValidUri = typeof art["uri"] === "string" && art["uri"].trim().length > 0;
                const hasIndex = art["index"] !== void 0;
                if (hasUri && !hasValidUri) {
                  errors.push({
                    instancePath: `${locPath}/physicalLocation/artifactLocation/uri`,
                    message: "artifactLocation.uri must be a non-empty string"
                  });
                } else if (!hasUri && !hasIndex) {
                  errors.push({
                    instancePath: `${locPath}/physicalLocation/artifactLocation`,
                    message: "artifactLocation must specify either a non-empty uri or an integer index"
                  });
                }
                if (hasIndex) {
                  const ai = art["index"];
                  if (typeof ai !== "number" || !Number.isInteger(ai) || ai < 0 || artifactsList === void 0 || ai >= artifactsList.length) {
                    errors.push({
                      instancePath: `${locPath}/physicalLocation/artifactLocation/index`,
                      message: `artifactLocation.index ${String(ai)} is out of bounds`
                    });
                  } else if (hasValidUri) {
                    const targetArt = artifactsList[ai];
                    if (isPlainObject(targetArt) && isPlainObject(targetArt["location"]) && typeof targetArt["location"]["uri"] === "string" && targetArt["location"]["uri"] !== art["uri"]) {
                      errors.push({
                        instancePath: `${locPath}/physicalLocation/artifactLocation/index`,
                        message: `artifactLocation.index ${ai} points to "${targetArt["location"]["uri"]}" instead of "${art["uri"]}"`
                      });
                    }
                  }
                }
              }
              const reg = phys["region"];
              if (reg !== void 0) {
                validateRegion(reg, `${locPath}/physicalLocation/region`, errors);
              }
            }
          });
        }
      }
    });
  });
  return { valid: errors.length === 0, errors };
}
function validateRegion(reg, regPath, errors) {
  if (!isPlainObject(reg)) {
    errors.push({ instancePath: regPath, message: "region must be an object" });
    return;
  }
  const charOffset = reg["charOffset"];
  const byteOffset = reg["byteOffset"];
  const charLength = reg["charLength"];
  const byteLength = reg["byteLength"];
  if (charOffset !== void 0 && (typeof charOffset !== "number" || !Number.isInteger(charOffset) || charOffset < 0)) {
    errors.push({ instancePath: `${regPath}/charOffset`, message: "charOffset must be an integer >= 0" });
  }
  if (charLength !== void 0 && (typeof charLength !== "number" || !Number.isInteger(charLength) || charLength < 0)) {
    errors.push({ instancePath: `${regPath}/charLength`, message: "charLength must be an integer >= 0" });
  }
  if (byteOffset !== void 0 && (typeof byteOffset !== "number" || !Number.isInteger(byteOffset) || byteOffset < 0)) {
    errors.push({ instancePath: `${regPath}/byteOffset`, message: "byteOffset must be an integer >= 0" });
  }
  if (byteLength !== void 0 && (typeof byteLength !== "number" || !Number.isInteger(byteLength) || byteLength < 0)) {
    errors.push({ instancePath: `${regPath}/byteLength`, message: "byteLength must be an integer >= 0" });
  }
  const startLine = reg["startLine"];
  const hasOffsetAnchor = charOffset !== void 0 || byteOffset !== void 0;
  if (startLine === void 0) {
    if (!hasOffsetAnchor) {
      errors.push({
        instancePath: `${regPath}/startLine`,
        message: "startLine must be an integer >= 1 (unless charOffset or byteOffset is provided)"
      });
      return;
    }
    if (reg["startColumn"] !== void 0 || reg["endLine"] !== void 0 || reg["endColumn"] !== void 0) {
      errors.push({
        instancePath: `${regPath}/startLine`,
        message: "startLine is required when startColumn, endLine, or endColumn is present"
      });
    }
    return;
  }
  if (typeof startLine !== "number" || !Number.isInteger(startLine) || startLine < 1) {
    errors.push({ instancePath: `${regPath}/startLine`, message: "startLine must be an integer >= 1" });
    return;
  }
  const startColumn = reg["startColumn"];
  if (startColumn !== void 0 && (typeof startColumn !== "number" || !Number.isInteger(startColumn) || startColumn < 1)) {
    errors.push({ instancePath: `${regPath}/startColumn`, message: "startColumn must be an integer >= 1" });
  }
  const endLine = reg["endLine"];
  if (endLine !== void 0) {
    if (typeof endLine !== "number" || !Number.isInteger(endLine) || endLine < startLine) {
      errors.push({
        instancePath: `${regPath}/endLine`,
        message: `endLine (${String(endLine)}) must be an integer >= startLine (${startLine})`
      });
    }
  }
  const endColumn = reg["endColumn"];
  if (endColumn !== void 0) {
    if (typeof endColumn !== "number" || !Number.isInteger(endColumn) || endColumn < 1) {
      errors.push({ instancePath: `${regPath}/endColumn`, message: "endColumn must be an integer >= 1" });
    } else if ((endLine === void 0 || endLine === startLine) && typeof startColumn === "number" && endColumn < startColumn) {
      errors.push({
        instancePath: `${regPath}/endColumn`,
        message: `endColumn (${endColumn}) must be >= startColumn (${startColumn}) on the same line`
      });
    }
  }
}
function resolveEffectiveResultLevel(res, run, rulesById) {
  if (res.level !== void 0)
    return res.level;
  const indexedRule = res.ruleIndex !== void 0 ? run.tool.driver.rules?.[res.ruleIndex] : void 0;
  const rule = indexedRule ?? (res.ruleId ? rulesById ? rulesById.get(res.ruleId) : run.tool.driver.rules?.find((r) => r.id === res.ruleId) : void 0);
  return rule?.defaultConfiguration?.level ?? "warning";
}
function getResultMessageText(res) {
  const msg = res.message;
  return msg?.text ?? msg?.id ?? "";
}
function sarifToGitHubAnnotations(log) {
  const lines = [];
  for (const run of log.runs) {
    const toolName = run.tool.driver.name;
    const rulesById = new Map((run.tool.driver.rules ?? []).map((r) => [r.id, r]));
    for (const res of run.results) {
      if (res.suppressions && res.suppressions.length > 0)
        continue;
      const effectiveLevel = resolveEffectiveResultLevel(res, run, rulesById);
      if (effectiveLevel === "none" || res.kind === "pass" || res.kind === "notApplicable")
        continue;
      const severity = effectiveLevel === "error" ? "error" : effectiveLevel === "note" ? "notice" : "warning";
      const loc = res.locations?.[0]?.physicalLocation;
      const params = [];
      if (loc?.artifactLocation?.uri) {
        let decodedUri = loc.artifactLocation.uri;
        try {
          decodedUri = decodeURIComponent(decodedUri);
        } catch {
        }
        params.push(`file=${escapeActionProperty(decodedUri)}`);
      }
      if (loc?.region?.startLine !== void 0) {
        params.push(`line=${loc.region.startLine}`);
      }
      if (loc?.region?.endLine !== void 0) {
        params.push(`endLine=${loc.region.endLine}`);
      }
      if (loc?.region?.startColumn !== void 0) {
        params.push(`col=${loc.region.startColumn}`);
      }
      if (loc?.region?.endColumn !== void 0) {
        params.push(`endColumn=${loc.region.endColumn}`);
      }
      const effectiveRuleId = res.ruleId ?? (res.ruleIndex !== void 0 ? run.tool.driver.rules?.[res.ruleIndex]?.id : void 0) ?? "rule";
      params.push(`title=${escapeActionProperty(`${toolName} (${effectiveRuleId})`)}`);
      const paramBlock = params.length > 0 ? ` ${params.join(",")}` : "";
      lines.push(`::${severity}${paramBlock}::${escapeActionData(getResultMessageText(res))}`);
    }
  }
  return lines;
}
function escapeActionData(value) {
  return value.replace(/%/g, "%25").replace(/\r/g, "%0D").replace(/\n/g, "%0A");
}
function escapeActionProperty(value) {
  return escapeActionData(value).replace(/:/g, "%3A").replace(/,/g, "%2C");
}
function isPlainObject(val) {
  return typeof val === "object" && val !== null && !Array.isArray(val);
}

// src/formatter.ts
import { existsSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { posix } from "node:path";
var ESLINT_SARIF_NEXT_VERSION = "0.1.2";
var PARSE_ERROR_RULE_ID = "eslint/fatal-parse-error";
var MAX_SOURCE_FILE_BYTES = 5 * 1024 * 1024;
function toPosixNormalized(rawPath) {
  let s = rawPath.trim();
  if (s.toLowerCase().startsWith("file://")) {
    try {
      const u = new URL(s);
      s = decodeURIComponent(u.pathname);
      if (/^\/[A-Za-z]:\//.test(s)) s = s.slice(1);
    } catch {
    }
  }
  s = s.replace(/\\/g, "/");
  const unc = /^\/\/([^/]+\/[^/]+)(\/.*)?$/.exec(s);
  if (unc) {
    const root = `//${unc[1].toLowerCase()}`;
    const rest = posix.normalize(unc[2] || "/");
    return { root, path: rest };
  }
  const win = /^([A-Za-z]):(\/.*)?$/.exec(s);
  if (win) {
    const root = `${win[1].toLowerCase()}:`;
    const rest = posix.normalize(win[2] || "/");
    return { root, path: rest };
  }
  if (s.startsWith("/")) {
    return { root: "/", path: posix.normalize(s) };
  }
  return { root: "", path: posix.normalize(s) };
}
function encodePathSegments(relPosix) {
  return relPosix.split("/").filter((seg) => seg.length > 0 && seg !== ".").map((seg) => seg === ".." ? ".." : encodeURIComponent(seg)).join("/");
}
function normalizeEslintArtifactUri(filePath, cwd) {
  const trimmed = (filePath ?? "").trim();
  if (!trimmed || trimmed === "<text>" || trimmed === "<input>") {
    return "eslint-input";
  }
  const fileNorm = toPosixNormalized(trimmed);
  const cwdNorm = toPosixNormalized(cwd || "/");
  if (fileNorm.root === "") {
    return encodePathSegments(fileNorm.path) || "eslint-input";
  }
  if (fileNorm.root === cwdNorm.root) {
    const rel = posix.relative(cwdNorm.path, fileNorm.path);
    if (!rel || rel === ".") {
      return encodePathSegments(posix.basename(fileNorm.path)) || "eslint-input";
    }
    if (!rel.startsWith("..")) {
      return encodePathSegments(rel);
    }
  }
  const encodedAbs = encodePathSegments(fileNorm.path);
  if (fileNorm.root.startsWith("//")) {
    return `file:${fileNorm.root}/${encodedAbs}`;
  }
  if (fileNorm.root.endsWith(":")) {
    return `file:///${fileNorm.root}/${encodedAbs}`;
  }
  return `file:///${encodedAbs}`;
}
function safeReadTextSource(filePath) {
  if (!filePath || filePath === "<text>" || filePath === "<input>" || !existsSync(filePath)) {
    return void 0;
  }
  try {
    const st = statSync(filePath);
    if (!st.isFile() || st.size > MAX_SOURCE_FILE_BYTES) return void 0;
    const buf = readFileSync(filePath);
    if (buf.includes(0)) return void 0;
    return buf.toString("utf8");
  } catch {
    return void 0;
  }
}
function buildLineStarts(source) {
  const starts = [0];
  for (let i = 0; i < source.length; i++) {
    if (source.charCodeAt(i) === 10) {
      starts.push(i + 1);
    }
  }
  return starts;
}
function offsetToLineColumn(lineStarts, offset, sourceLength) {
  const safeOffset = Number.isFinite(offset) ? Math.trunc(offset) : 0;
  const clamped = Math.max(0, Math.min(safeOffset, sourceLength));
  let lo = 0;
  let hi = lineStarts.length - 1;
  while (lo <= hi) {
    const mid = lo + hi >>> 1;
    const start = lineStarts[mid] ?? 0;
    if (start <= clamped) {
      lo = mid + 1;
    } else {
      hi = mid - 1;
    }
  }
  const lineIdx = Math.max(0, hi);
  const lineStart = lineStarts[lineIdx] ?? 0;
  return { line: lineIdx + 1, column: clamped - lineStart + 1 };
}
function getSourceLine(source, lineStarts, line1) {
  if (!source || !lineStarts || !line1 || line1 < 1 || line1 > lineStarts.length) {
    return void 0;
  }
  const start = lineStarts[line1 - 1] ?? 0;
  const nextStart = line1 < lineStarts.length ? lineStarts[line1] ?? source.length : source.length;
  return source.slice(start, nextStart).replace(/\r?\n$/, "");
}
function editToSarifFix(uri, edit, descriptionText, source, lineStarts) {
  const [rawStart, rawEnd] = edit.range;
  const safeStart = Number.isFinite(rawStart) ? Math.max(0, Math.trunc(rawStart)) : 0;
  const safeEnd = Number.isFinite(rawEnd) ? Math.max(safeStart, Math.trunc(rawEnd)) : safeStart;
  if (source !== void 0 && lineStarts !== void 0) {
    const s = offsetToLineColumn(lineStarts, safeStart, source.length);
    const e = offsetToLineColumn(lineStarts, safeEnd, source.length);
    return {
      description: { text: descriptionText },
      artifactChanges: [
        {
          artifactLocation: { uri },
          replacements: [
            {
              deletedRegion: {
                startLine: s.line,
                startColumn: s.column,
                endLine: e.line,
                endColumn: e.column,
                charOffset: safeStart,
                charLength: safeEnd - safeStart
              },
              insertedContent: { text: edit.text }
            }
          ]
        }
      ]
    };
  }
  return {
    description: { text: descriptionText },
    artifactChanges: [
      {
        artifactLocation: { uri },
        replacements: [
          {
            deletedRegion: {
              charOffset: safeStart,
              charLength: safeEnd - safeStart
            },
            insertedContent: { text: edit.text }
          }
        ]
      }
    ]
  };
}
function convertFixesAndSuggestions(uri, fix, suggestions, source, lineStarts) {
  const out = [];
  if (fix && Array.isArray(fix.range) && fix.range.length >= 2) {
    out.push(editToSarifFix(uri, fix, "Apply ESLint autofix", source, lineStarts));
  }
  if (Array.isArray(suggestions)) {
    for (const sug of suggestions) {
      if (sug?.fix && Array.isArray(sug.fix.range) && sug.fix.range.length >= 2) {
        out.push(editToSarifFix(uri, sug.fix, sug.desc || "Apply ESLint suggestion", source, lineStarts));
      }
    }
  }
  return out.length > 0 ? out : void 0;
}
function severityToSarifLevel(severity, fatal) {
  if (fatal || severity === 2) return "error";
  if (severity === 1) return "warning";
  return "none";
}
function extractValidHttpHelpUri(rawUrl) {
  if (!rawUrl || typeof rawUrl !== "string") return void 0;
  try {
    const parsed = new URL(rawUrl.trim());
    if (parsed.protocol === "https:" || parsed.protocol === "http:") {
      return parsed.toString();
    }
  } catch {
  }
  return void 0;
}
function extractSecuritySeverity(meta) {
  const raw = meta?.["security-severity"] ?? meta?.docs?.["security-severity"];
  if (raw === void 0 || raw === null) return void 0;
  const num = typeof raw === "number" ? raw : Number(String(raw).trim());
  if (!Number.isFinite(num) || num < 0 || num > 10) return void 0;
  return String(raw).trim();
}
function ruleMetaToDescriptor(ruleId, meta, defaultLevel) {
  const desc = {
    id: ruleId,
    defaultConfiguration: { level: defaultLevel }
  };
  if (meta?.docs?.description) {
    desc.shortDescription = { text: meta.docs.description };
  }
  const helpUri = extractValidHttpHelpUri(meta?.docs?.url);
  if (helpUri) {
    desc.helpUri = helpUri;
  }
  const tags = [];
  if (meta?.type) tags.push(meta.type);
  if (meta?.docs?.category) tags.push(meta.docs.category);
  const secSev = extractSecuritySeverity(meta);
  if (tags.length > 0 || meta?.deprecated || secSev !== void 0) {
    desc.properties = {
      ...tags.length > 0 ? { tags } : {},
      ...meta?.deprecated ? { deprecated: true } : {},
      ...secSev !== void 0 ? { "security-severity": secSev } : {}
    };
  }
  return desc;
}
function lookupOwnRuleMeta(rulesMeta, ruleId) {
  if (!rulesMeta || typeof rulesMeta !== "object") return void 0;
  return Object.hasOwn(rulesMeta, ruleId) ? rulesMeta[ruleId] : void 0;
}
function resolveEffectiveRuleId(msg) {
  return msg.ruleId ?? (msg.fatal ? PARSE_ERROR_RULE_ID : "eslint/general");
}
function toValidPositiveInt(val) {
  return typeof val === "number" && Number.isInteger(val) && val >= 1 ? val : void 0;
}
function convertMessageToSarifResult(msg, uri, ruleIndex, source, lineStarts, isSuppressedList) {
  const ruleId = resolveEffectiveRuleId(msg);
  const level = severityToSarifLevel(msg.severity, msg.fatal);
  const startLine = toValidPositiveInt(msg.line);
  const startColumn = startLine !== void 0 ? toValidPositiveInt(msg.column) : void 0;
  const rawEndLine = toValidPositiveInt(msg.endLine);
  const endLine = rawEndLine !== void 0 && startLine !== void 0 && rawEndLine >= startLine ? rawEndLine : void 0;
  const sameLine = !endLine || !startLine || endLine === startLine;
  const rawEndCol = toValidPositiveInt(msg.endColumn);
  const endColumn = startLine !== void 0 && rawEndCol !== void 0 && (!sameLine || !startColumn || rawEndCol >= startColumn) ? rawEndCol : void 0;
  const lineSnippet = getSourceLine(source, lineStarts, startLine);
  const fpBasis = lineSnippet ?? `${uri}:${startLine ?? 0}:${msg.message}`;
  const fp = computeLineFingerprint({ lineContent: fpBasis, ruleId });
  let suppressions;
  if (msg.suppressions && msg.suppressions.length > 0) {
    suppressions = msg.suppressions.map((s) => ({
      kind: s.kind === "external" ? "external" : "inSource",
      status: "accepted",
      ...s.justification ? { justification: s.justification } : {}
    }));
  } else if (isSuppressedList) {
    suppressions = [{ kind: "inSource", status: "accepted" }];
  }
  const fixes = convertFixesAndSuggestions(uri, msg.fix, msg.suggestions, source, lineStarts);
  const result = {
    ruleId,
    ruleIndex,
    level,
    message: { text: msg.message },
    locations: [
      {
        physicalLocation: {
          artifactLocation: { uri },
          ...startLine !== void 0 ? {
            region: {
              startLine,
              ...startColumn !== void 0 ? { startColumn } : {},
              ...endLine !== void 0 ? { endLine } : {},
              ...endColumn !== void 0 ? { endColumn } : {},
              ...lineSnippet !== void 0 ? { snippet: { text: lineSnippet } } : {}
            }
          } : {}
        }
      }
    ],
    partialFingerprints: { primaryLocationLineHash: fp },
    ...suppressions ? { suppressions } : {},
    ...fixes ? { fixes } : {},
    ...msg.messageId ? { properties: { messageId: msg.messageId } } : {}
  };
  return result;
}

// src/stream.ts
import { once } from "node:events";
async function writeChunk(stream, chunk) {
  if (!stream.write(chunk)) {
    await once(stream, "drain");
  }
}
async function streamEslintToSarif(results, output, options = {}) {
  const cwd = options.cwd ?? process.cwd();
  const envIgnoreSuppressed = /^(true|1)$/i.test(process.env["SARIF_ESLINT_IGNORE_SUPPRESSED"] ?? "");
  const envEmbed = process.env["SARIF_ESLINT_EMBED"];
  const includeSuppressed = options.includeSuppressed ?? !envIgnoreSuppressed;
  const embedSnippets = envEmbed !== void 0 ? !/^(false|0)$/i.test(envEmbed) : true;
  const readDisk = options.readSourceFromDisk ?? false;
  const rulesMap = /* @__PURE__ */ new Map();
  const ruleIndexMap = /* @__PURE__ */ new Map();
  const ensureRule = (ruleId, level) => {
    const existing = ruleIndexMap.get(ruleId);
    if (existing !== void 0) return existing;
    const idx = rulesMap.size;
    ruleIndexMap.set(ruleId, idx);
    rulesMap.set(ruleId, ruleMetaToDescriptor(ruleId, lookupOwnRuleMeta(options.rulesMeta, ruleId), level));
    return idx;
  };
  const headerPrefix = `{"$schema":${JSON.stringify(SARIF_SCHEMA_URL)},"version":"2.1.0","runs":[{"results":[`;
  await writeChunk(output, headerPrefix);
  let resultCount = 0;
  let errorCount = 0;
  let warningCount = 0;
  let hasFatal = false;
  for await (const fileRes of results) {
    const uri = normalizeEslintArtifactUri(fileRes.filePath, cwd);
    let effectiveSource = embedSnippets ? fileRes.source : void 0;
    if (embedSnippets && effectiveSource === void 0 && readDisk) {
      effectiveSource = safeReadTextSource(fileRes.filePath);
    }
    const lineStarts = effectiveSource !== void 0 ? buildLineStarts(effectiveSource) : void 0;
    if ((fileRes.fatalErrorCount ?? 0) > 0) hasFatal = true;
    for (const msg of fileRes.messages) {
      if (msg.fatal) hasFatal = true;
      const ruleId = resolveEffectiveRuleId(msg);
      const level = severityToSarifLevel(msg.severity, msg.fatal);
      if (level === "error") errorCount++;
      else if (level === "warning") warningCount++;
      const rIdx = ensureRule(ruleId, level);
      const sarifRes = convertMessageToSarifResult(msg, uri, rIdx, effectiveSource, lineStarts, false);
      const prefix = resultCount === 0 ? "" : ",";
      await writeChunk(output, prefix + JSON.stringify(sarifRes));
      resultCount++;
    }
    if (includeSuppressed && fileRes.suppressedMessages) {
      for (const msg of fileRes.suppressedMessages) {
        const ruleId = resolveEffectiveRuleId(msg);
        const level = severityToSarifLevel(msg.severity, msg.fatal);
        const rIdx = ensureRule(ruleId, level);
        const sarifRes = convertMessageToSarifResult(msg, uri, rIdx, effectiveSource, lineStarts, true);
        const prefix = resultCount === 0 ? "" : ",";
        await writeChunk(output, prefix + JSON.stringify(sarifRes));
        resultCount++;
      }
    }
  }
  const driver = {
    name: options.toolName ?? "ESLint",
    ...options.toolVersion ? { version: options.toolVersion } : {},
    informationUri: options.informationUri ?? "https://eslint.org",
    rules: Array.from(rulesMap.values())
  };
  const invocations = [{ executionSuccessful: !hasFatal }];
  const trailer = `],"tool":{"driver":${JSON.stringify(driver)}},"invocations":${JSON.stringify(invocations)}}]}
`;
  await writeChunk(output, trailer);
  return { resultCount, errorCount, warningCount, hasFatal };
}

// src/cli.ts
async function readStreamText(input) {
  const chunks = [];
  for await (const chunk of input) {
    chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(String(chunk)));
  }
  return Buffer.concat(chunks).toString("utf8");
}
function normalizeArgv(argv) {
  const out = [];
  for (const arg of argv) {
    if (arg.startsWith("--") && arg.includes("=")) {
      const eq = arg.indexOf("=");
      out.push(arg.slice(0, eq), arg.slice(eq + 1));
    } else if (arg.startsWith("-o=")) {
      out.push("-o", arg.slice(3));
    } else {
      out.push(arg);
    }
  }
  return out;
}
async function runCli(rawArgv, io) {
  const argv = normalizeArgv(rawArgv);
  if (argv.includes("--version") || argv.includes("-v")) {
    process.stdout.write(`${ESLINT_SARIF_NEXT_VERSION}
`);
    return 0;
  }
  let inputPath = "-";
  let sawInputArg = false;
  let outputPath = "-";
  let cwd = process.cwd();
  let validate = false;
  let annotations = false;
  let asJson = false;
  let failOn = "none";
  const emitCliError = (msg, extra) => {
    if (asJson || argv.includes("--json")) {
      process.stdout.write(JSON.stringify({ valid: false, error: msg, ...extra }, null, 2) + "\n");
    } else {
      process.stderr.write(`eslint-sarif-next error: ${msg}
`);
    }
    return 2;
  };
  try {
    for (let i = 0; i < argv.length; i++) {
      const arg = argv[i];
      if (arg === "-h" || arg === "--help") {
        process.stdout.write(
          "Usage: eslint-sarif-next <eslint-json|-> [-o <out.sarif|->] [--cwd <dir>] [--validate] [--annotations] [--json] [--fail-on none|warning|error]\n"
        );
        return 0;
      } else if (arg === "-o" || arg === "--output") {
        const next = argv[++i];
        if (!next) throw new Error(`Flag ${arg} requires a value`);
        outputPath = next;
      } else if (arg === "--cwd") {
        const next = argv[++i];
        if (!next) throw new Error("Flag --cwd requires a directory path");
        cwd = next;
      } else if (arg === "--validate") {
        validate = true;
      } else if (arg === "--annotations") {
        annotations = true;
      } else if (arg === "--json") {
        asJson = true;
      } else if (arg === "--fail-on") {
        const val = argv[++i];
        if (val !== "none" && val !== "warning" && val !== "error") {
          throw new Error(`Invalid --fail-on value "${String(val)}"; expected none, warning, or error`);
        }
        failOn = val;
      } else if (arg.startsWith("-") && arg !== "-") {
        throw new Error(`Unknown flag "${arg}"`);
      } else {
        if (sawInputArg) {
          throw new Error(`Unexpected extra positional argument "${arg}"`);
        }
        inputPath = arg;
        sawInputArg = true;
      }
    }
    if (outputPath === "-" && (asJson || annotations)) {
      throw new Error("--json and --annotations require -o <out.sarif> so stdout is not mixed with raw SARIF");
    }
    const rawJson = inputPath === "-" ? await readStreamText(io?.stdin ?? process.stdin) : await readFile(inputPath, "utf8");
    const parsed = JSON.parse(rawJson);
    if (!Array.isArray(parsed)) {
      return emitCliError("ESLint JSON input must be an array of LintResult objects.");
    }
    const results = parsed;
    if (outputPath === "-") {
      if (validate) {
        const chunks = [];
        const memSink = new Writable({
          write(chunk, _enc, cb) {
            chunks.push(chunk.toString("utf8"));
            cb();
          }
        });
        const stats3 = await streamEslintToSarif(results, memSink, { cwd });
        memSink.end();
        await finished(memSink);
        const sarifText = chunks.join("");
        const sarifObj = JSON.parse(sarifText);
        const v = validateSarifLog(sarifObj);
        if (!v.valid) {
          return emitCliError(`SARIF validation failed: ${JSON.stringify(v.errors)}`);
        }
        process.stdout.write(sarifText);
        if (failOn === "error" && stats3.errorCount > 0) return 1;
        if (failOn === "warning" && (stats3.errorCount > 0 || stats3.warningCount > 0)) return 1;
        return 0;
      }
      const stats2 = await streamEslintToSarif(results, process.stdout, { cwd });
      if (failOn === "error" && stats2.errorCount > 0) return 1;
      if (failOn === "warning" && (stats2.errorCount > 0 || stats2.warningCount > 0)) return 1;
      return 0;
    }
    await mkdir(dirname(resolve(outputPath)), { recursive: true });
    const ws = createWriteStream(outputPath, { encoding: "utf8" });
    const stats = await streamEslintToSarif(results, ws, { cwd });
    ws.end();
    await finished(ws);
    let valid;
    let annotationLines;
    if (validate || annotations) {
      const sarifRaw = JSON.parse(await readFile(outputPath, "utf8"));
      if (validate) {
        const v = validateSarifLog(sarifRaw);
        valid = v.valid;
        if (!v.valid) {
          return emitCliError("SARIF validation failed", { outputPath, ...stats, errors: v.errors });
        }
      }
      if (annotations) {
        annotationLines = sarifToGitHubAnnotations(sarifRaw);
        if (!asJson) {
          for (const line of annotationLines) {
            process.stdout.write(line + "\n");
          }
        }
      }
    }
    if (asJson) {
      process.stdout.write(
        JSON.stringify(
          {
            outputPath,
            resultCount: stats.resultCount,
            errorCount: stats.errorCount,
            warningCount: stats.warningCount,
            hasFatal: stats.hasFatal,
            ...valid !== void 0 ? { valid } : {},
            ...annotationLines !== void 0 ? { annotations: annotationLines } : {}
          },
          null,
          2
        ) + "\n"
      );
    }
    if (failOn === "error" && stats.errorCount > 0) return 1;
    if (failOn === "warning" && (stats.errorCount > 0 || stats.warningCount > 0)) return 1;
    return 0;
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    return emitCliError(msg);
  }
}
function isDirectCliExecution(metaUrl, argv1) {
  if (!argv1) return false;
  try {
    return realpathSync(fileURLToPath(metaUrl)) === realpathSync(resolve(argv1));
  } catch {
    return metaUrl === pathToFileURL(resolve(argv1)).href;
  }
}
if (isDirectCliExecution(import.meta.url, process.argv[1])) {
  runCli(process.argv.slice(2)).then((code) => {
    process.exitCode = code;
  });
}
export {
  runCli
};
