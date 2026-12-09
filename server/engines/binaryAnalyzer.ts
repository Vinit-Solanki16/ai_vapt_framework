import crypto from "node:crypto";
import type {
  ArtifactInputFile,
  AssessmentDomain,
  BinaryHardeningSummary,
  UnifiedFinding,
} from "../types.ts";
import { buildUnifiedFinding } from "./evidenceAndGap.ts";

const DANGEROUS_C_SYMBOLS = [
  "strcpy",
  "strcat",
  "gets",
  "sprintf",
  "vsprintf",
  "scanf",
  "mktemp",
  "tmpnam",
  "system",
  "popen",
  "memcpy",
  "WinExec",
  "ShellExecuteA",
  "LoadLibraryA",
  "lstrcpy",
  "wsprintfA",
];

export function computeShannonEntropy(buf: Buffer): number {
  if (buf.length === 0) return 0;
  const counts = new Uint32Array(256);
  for (let i = 0; i < buf.length; i++) {
    counts[buf[i]]++;
  }
  let entropy = 0;
  const len = buf.length;
  for (let i = 0; i < 256; i++) {
    if (counts[i] === 0) continue;
    const p = counts[i] / len;
    entropy -= p * Math.log2(p);
  }
  return Number(entropy.toFixed(3));
}

function extractAsciiStrings(buf: Buffer, minLen = 5, maxStrings = 2500): string[] {
  const results: string[] = [];
  let start = -1;
  const limit = Math.min(buf.length, 4 * 1024 * 1024);
  for (let i = 0; i < limit; i++) {
    const b = buf[i];
    const printable = b >= 0x20 && b <= 0x7e;
    if (printable) {
      if (start === -1) start = i;
    } else if (start !== -1) {
      if (i - start >= minLen) {
        results.push(buf.subarray(start, i).toString("ascii"));
        if (results.length >= maxStrings) break;
      }
      start = -1;
    }
  }
  if (start !== -1 && limit - start >= minLen && results.length < maxStrings) {
    results.push(buf.subarray(start, limit).toString("ascii"));
  }
  return results;
}

interface ExtendedBinaryNotes {
  elfFortified?: boolean;
  elfHasRpath?: boolean;
  peCfgEnabled?: boolean;
  peHighEntropyVa?: boolean;
  machoStackExec?: boolean;
  embeddedElfCount?: number;
}

function parseElf(buf: Buffer, strings: string[]): { summary: Partial<BinaryHardeningSummary>; notes: ExtendedBinaryNotes } {
  const is64 = buf[4] === 2;
  const isLittle = buf[5] === 1;
  const readU16 = (off: number) => (isLittle ? buf.readUInt16LE(off) : buf.readUInt16BE(off));
  const readU32 = (off: number) => (isLittle ? buf.readUInt32LE(off) : buf.readUInt32BE(off));

  const eType = buf.length >= 18 ? readU16(16) : 0;
  const eMachine = buf.length >= 20 ? readU16(18) : 0;
  const archMap: Record<number, string> = {
    3: "x86",
    40: "ARM",
    62: "x86_64",
    183: "ARM64 (AArch64)",
    243: "RISC-V",
    8: "MIPS",
  };
  const joined = strings.join("\n");
  const hasCanary = /__stack_chk_fail|__stack_chk_guard/.test(joined);
  const hasFortify = /__(?:memcpy|strcpy|sprintf|snprintf|printf|fgets|read|memmove)_chk\b/.test(joined);
  const hasRpath = /\b(?:RPATH|RUNPATH)\b|(?:\$ORIGIN|\/tmp\/|\.\.\/lib)/.test(joined);
  const hasGnuStack = buf.includes(Buffer.from("GNU_STACK")) || buf.includes(Buffer.from(".note.gnu.property"));
  const hasRelro = buf.includes(Buffer.from("GNU_RELRO")) || joined.includes("BIND_NOW");
  const hasBindNow = joined.includes("BIND_NOW");
  const isStripped = !joined.includes(".symtab");

  // Scan program headers if available for PT_GNU_STACK (0x6474e551) and PT_GNU_RELRO (0x6474e552)
  let nxState: "enabled" | "disabled" | "unknown" = hasGnuStack ? "enabled" : "unknown";
  let relroState: "full" | "partial" | "none" | "n/a" = hasRelro
    ? hasBindNow
      ? "full"
      : "partial"
    : "none";

  try {
    const ePhoff = is64 ? Number(isLittle ? buf.readBigUInt64LE(32) : buf.readBigUInt64BE(32)) : readU32(28);
    const ePhentsize = is64 ? readU16(54) : readU16(42);
    const ePhnum = is64 ? readU16(56) : readU16(44);
    for (let i = 0; i < Math.min(ePhnum, 64); i++) {
      const off = ePhoff + i * ePhentsize;
      if (off + 8 > buf.length) break;
      const pType = readU32(off);
      const pFlags = is64 ? readU32(off + 4) : off + 28 <= buf.length ? readU32(off + 24) : 0;
      if (pType === 0x6474e551) {
        // PT_GNU_STACK: PF_X is bit 0 (0x1)
        nxState = (pFlags & 0x1) === 0 ? "enabled" : "disabled";
      } else if (pType === 0x6474e552) {
        relroState = hasBindNow ? "full" : "partial";
      }
    }
  } catch {
    // Keep heuristic values
  }

  return {
    summary: {
      format: "ELF",
      architecture: archMap[eMachine] || `ELF Machine 0x${eMachine.toString(16)}`,
      bitness: is64 ? "64-bit" : "32-bit",
      endianness: isLittle ? "Little Endian" : "Big Endian",
      hardening: {
        pieOrAslr: eType === 3 ? "enabled" : eType === 2 ? "disabled" : "unknown",
        nxOrDep: nxState,
        relro: relroState,
        stackCanary: hasCanary ? "detected" : "not_detected",
        codeSignature: "unknown",
        stripped: isStripped ? "yes" : "no",
      },
    },
    notes: {
      elfFortified: hasFortify,
      elfHasRpath: hasRpath,
    },
  };
}

function parsePe(buf: Buffer, strings: string[]): { summary: Partial<BinaryHardeningSummary>; notes: ExtendedBinaryNotes } {
  let peOffset = 0;
  if (buf.length >= 64) {
    peOffset = buf.readUInt32LE(60);
  }
  let machine = 0;
  let magic = 0;
  let dllCharacteristics = 0;
  let hasSecurityDir = false;

  if (peOffset > 0 && peOffset + 24 < buf.length && buf.subarray(peOffset, peOffset + 4).equals(Buffer.from("PE\0\0"))) {
    machine = buf.readUInt16LE(peOffset + 4);
    const optOffset = peOffset + 24;
    if (optOffset + 96 <= buf.length) {
      magic = buf.readUInt16LE(optOffset);
      dllCharacteristics = buf.readUInt16LE(optOffset + 70);
      const secDirOffset = magic === 0x20b ? optOffset + 144 : optOffset + 128;
      if (secDirOffset + 8 <= buf.length) {
        const certRva = buf.readUInt32LE(secDirOffset);
        const certSize = buf.readUInt32LE(secDirOffset + 4);
        hasSecurityDir = certRva > 0 && certSize > 0;
      }
    }
  }

  const archMap: Record<number, string> = {
    0x14c: "x86 (i386)",
    0x8664: "x86_64 (AMD64)",
    0xaa64: "ARM64",
  };
  const aslr = (dllCharacteristics & 0x0040) !== 0;
  const nxCompat = (dllCharacteristics & 0x0100) !== 0;
  const cfgEnabled = (dllCharacteristics & 0x4000) !== 0;
  const highEntropyVa = (dllCharacteristics & 0x0020) !== 0;
  const joined = strings.join("\n");
  const hasCanary = /__security_cookie|__security_check_cookie/.test(joined);

  return {
    summary: {
      format: "PE",
      architecture: archMap[machine] || `PE Machine 0x${machine.toString(16)}`,
      bitness: magic === 0x20b ? "64-bit" : magic === 0x10b ? "32-bit" : "Unknown",
      endianness: "Little Endian",
      hardening: {
        pieOrAslr: magic ? (aslr ? "enabled" : "disabled") : "unknown",
        nxOrDep: magic ? (nxCompat ? "enabled" : "disabled") : "unknown",
        relro: "n/a",
        stackCanary: hasCanary ? "detected" : "not_detected",
        codeSignature: magic ? (hasSecurityDir ? "present" : "absent") : "unknown",
        stripped: "unknown",
      },
    },
    notes: {
      peCfgEnabled: magic ? cfgEnabled : undefined,
      peHighEntropyVa: magic === 0x20b ? highEntropyVa : undefined,
    },
  };
}

function parseMachO(buf: Buffer, strings: string[]): { summary: Partial<BinaryHardeningSummary>; notes: ExtendedBinaryNotes } {
  const magic = buf.length >= 4 ? buf.readUInt32BE(0) : 0;
  const is64 = magic === 0xcffaedfe || magic === 0xfeedfacf;
  const isLittle = magic === 0xcffaedfe || magic === 0xcefaedfe;
  const readU32 = (off: number) => (isLittle ? buf.readUInt32LE(off) : buf.readUInt32BE(off));
  const cpuType = buf.length >= 8 ? readU32(4) : 0;
  const ncmds = buf.length >= 20 ? readU32(16) : 0;
  const flags = buf.length >= 28 ? readU32(24) : 0;
  const pie = (flags & 0x200000) !== 0;
  const noHeapExec = (flags & 0x1000000) !== 0;
  const allowStackExec = (flags & 0x20000) !== 0;
  const joined = strings.join("\n");
  const hasCanary = /___stack_chk_fail|___stack_chk_guard/.test(joined);

  // Walk Mach-O load commands for LC_CODE_SIGNATURE (0x1d)
  let hasLcCodeSig = false;
  let offset = is64 ? 32 : 28;
  for (let i = 0; i < Math.min(ncmds, 128) && offset + 8 <= buf.length; i++) {
    const cmd = readU32(offset);
    const cmdSize = readU32(offset + 4);
    if (cmd === 0x1d) {
      hasLcCodeSig = true;
      break;
    }
    if (cmdSize < 8) break;
    offset += cmdSize;
  }
  const hasCodeSig = hasLcCodeSig || (buf.includes(Buffer.from("__LINKEDIT")) && joined.includes("CodeSignature"));

  const arch =
    cpuType === 0x01000007
      ? "x86_64"
      : cpuType === 0x0100000c
        ? "ARM64 (Apple Silicon)"
        : `Mach-O CPU 0x${cpuType.toString(16)}`;

  return {
    summary: {
      format: "Mach-O",
      architecture: arch,
      bitness: is64 ? "64-bit" : "32-bit",
      endianness: isLittle ? "Little Endian" : "Big Endian",
      hardening: {
        pieOrAslr: pie ? "enabled" : "disabled",
        nxOrDep: allowStackExec ? "disabled" : noHeapExec ? "enabled" : "unknown",
        relro: "n/a",
        stackCanary: hasCanary ? "detected" : "not_detected",
        codeSignature: hasCodeSig ? "present" : "absent",
        stripped: "unknown",
      },
    },
    notes: {
      machoStackExec: allowStackExec,
    },
  };
}

function countEmbeddedElfHeaders(buf: Buffer): number {
  let count = 0;
  let idx = buf.indexOf(Buffer.from([0x7f, 0x45, 0x4c, 0x46]), 4);
  while (idx !== -1 && count < 32) {
    count += 1;
    idx = buf.indexOf(Buffer.from([0x7f, 0x45, 0x4c, 0x46]), idx + 4);
  }
  return count;
}

/**
 * Defensive static binary & firmware hardening inspection (metadata, integrity hashes,
 * compiler mitigations, entropy, dangerous C API imports). Never executes uploaded binaries.
 */
export function analyzeBinaryAndFirmwareArtifacts(
  runId: string,
  files: ArtifactInputFile[],
  domain: AssessmentDomain = "binary_firmware"
): {
  findings: UnifiedFinding[];
  binarySummaries: BinaryHardeningSummary[];
  filesAnalyzed: number;
  bytesAnalyzed: number;
} {
  const findings: UnifiedFinding[] = [];
  const binarySummaries: BinaryHardeningSummary[] = [];
  let bytesAnalyzed = 0;

  for (const file of files) {
    const buf = file.content;
    bytesAnalyzed += buf.length;
    const sha256 = crypto.createHash("sha256").update(buf).digest("hex");
    const sha512 = crypto.createHash("sha512").update(buf).digest("hex");
    const entropy = computeShannonEntropy(buf);
    const strings = extractAsciiStrings(buf);
    const joinedLower = strings.join("\n");

    const dangerousImports = DANGEROUS_C_SYMBOLS.filter((sym) =>
      new RegExp(`\\b${sym}\\b`).test(joinedLower)
    );

    let parsed: Partial<BinaryHardeningSummary> = {
      format: "Unknown",
      architecture: "Unknown",
      bitness: "Unknown",
      endianness: "Unknown",
      hardening: {
        pieOrAslr: "unknown",
        nxOrDep: "unknown",
        relro: "n/a",
        stackCanary: "unknown",
        codeSignature: "unknown",
        stripped: "unknown",
      },
    };

    let extNotes: ExtendedBinaryNotes = {};

    if (buf.length >= 4 && buf[0] === 0x7f && buf[1] === 0x45 && buf[2] === 0x4c && buf[3] === 0x46) {
      const res = parseElf(buf, strings);
      parsed = res.summary;
      extNotes = res.notes;
    } else if (buf.length >= 2 && buf[0] === 0x4d && buf[1] === 0x5a) {
      const res = parsePe(buf, strings);
      parsed = res.summary;
      extNotes = res.notes;
    } else if (
      buf.length >= 4 &&
      [0xfeedface, 0xfeedfacf, 0xcefaedfe, 0xcffaedfe, 0xcafebabe].includes(buf.readUInt32BE(0))
    ) {
      const res = parseMachO(buf, strings);
      parsed = res.summary;
      extNotes = res.notes;
    } else if (
      buf.length >= 4 &&
      (buf.subarray(0, 4).toString("ascii") === "hsqs" ||
        buf.subarray(0, 4).toString("ascii") === "sqsh" ||
        buf.readUInt32BE(0) === 0x27051956 || // U-Boot uImage
        (buf[0] === 0x1f && buf[1] === 0x8b)) // GZIP firmware blob
    ) {
      const fwType =
        buf.subarray(0, 4).toString("ascii") === "hsqs" || buf.subarray(0, 4).toString("ascii") === "sqsh"
          ? "SquashFS Firmware Image"
          : buf.readUInt32BE(0) === 0x27051956
            ? "U-Boot uImage"
            : "GZIP Compressed Firmware";
      extNotes.embeddedElfCount = countEmbeddedElfHeaders(buf);
      parsed = {
        format: "Firmware/Archive",
        architecture: fwType,
        bitness: "Unknown",
        endianness: "Unknown",
        hardening: {
          pieOrAslr: "unknown",
          nxOrDep: "unknown",
          relro: "n/a",
          stackCanary: "unknown",
          codeSignature: "absent",
          stripped: "unknown",
        },
      };
    }

    const entropyAssessment: BinaryHardeningSummary["entropyAssessment"] =
      entropy >= 7.2
        ? "High (Likely Packed/Encrypted)"
        : entropy >= 6.2
          ? "Elevated (Compressed/Obfuscated)"
          : "Normal";

    const summary: BinaryHardeningSummary = {
      fileName: file.name,
      format: parsed.format ?? "Unknown",
      architecture: parsed.architecture ?? "Unknown",
      bitness: parsed.bitness ?? "Unknown",
      endianness: parsed.endianness ?? "Unknown",
      sizeBytes: buf.length,
      sha256,
      sha512,
      shannonEntropy: entropy,
      entropyAssessment,
      hardening: parsed.hardening!,
      dangerousImports,
      embeddedStringsCount: strings.length,
    };
    binarySummaries.push(summary);

    // Emit defensive hardening findings
    if (summary.hardening.pieOrAslr === "disabled") {
      findings.push(
        buildUnifiedFinding({
          runId,
          domain,
          title: `Missing PIE / ASLR Position-Independent Hardening (${summary.format})`,
          description: `The ${summary.format} artifact "${file.name}" does not have PIE/DYNAMIC_BASE enabled, weakening address-space layout randomization.`,
          severity: "high",
          cvssScore: 7.1,
          confidence: 94,
          verificationStatus: "confirmed",
          origin: "binary_parser",
          cweId: "CWE-119",
          owaspCategory: "Binary Hardening",
          affectedComponent: file.name,
          remediation:
            summary.format === "PE"
              ? "Rebuild with /DYNAMICBASE and /HIGHENTROPYVA linker flags."
              : "Rebuild with -fPIE -pie compiler and linker flags.",
          location: file.name,
          excerpt: `Format=${summary.format}, Arch=${summary.architecture}, PIE/ASLR=disabled, SHA256=${sha256.slice(0, 16)}`,
        })
      );
    }

    if (summary.hardening.nxOrDep === "disabled") {
      findings.push(
        buildUnifiedFinding({
          runId,
          domain,
          title: `Executable Stack / Missing NX-DEP Mitigation (${summary.format})`,
          description: `Non-executable stack/memory protection (NX / DEP) is disabled in "${file.name}".`,
          severity: "high",
          cvssScore: 7.4,
          confidence: 94,
          verificationStatus: "confirmed",
          origin: "binary_parser",
          cweId: "CWE-119",
          owaspCategory: "Binary Hardening",
          affectedComponent: file.name,
          remediation:
            summary.format === "PE"
              ? "Enable /NXCOMPAT during linking."
              : "Ensure PT_GNU_STACK is non-executable (-z noexecstack).",
          location: file.name,
          excerpt: `Format=${summary.format}, NX/DEP=disabled, SHA256=${sha256.slice(0, 16)}`,
        })
      );
    }

    if (summary.format === "ELF" && summary.hardening.relro === "none") {
      findings.push(
        buildUnifiedFinding({
          runId,
          domain,
          title: "Missing RELRO Hardening on ELF Binary",
          description: `The ELF binary "${file.name}" lacks GNU_RELRO relocation read-only protection.`,
          severity: "medium",
          cvssScore: 5.8,
          confidence: 90,
          verificationStatus: "confirmed",
          origin: "binary_parser",
          cweId: "CWE-123",
          owaspCategory: "Binary Hardening",
          affectedComponent: file.name,
          remediation: "Link ELF binaries with -Wl,-z,relro,-z,now for Full RELRO protection.",
          location: file.name,
          excerpt: `ELF Arch=${summary.architecture}, RELRO=none`,
        })
      );
    }

    if (summary.hardening.codeSignature === "absent" && (summary.format === "PE" || summary.format === "Mach-O")) {
      findings.push(
        buildUnifiedFinding({
          runId,
          domain,
          title: `Unsigned ${summary.format} Executable Artifact`,
          description: `No Authenticode / Mach-O code signature directory was detected in "${file.name}".`,
          severity: "medium",
          cvssScore: 5.5,
          confidence: 88,
          verificationStatus: "confirmed",
          origin: "binary_parser",
          cweId: "CWE-345",
          owaspCategory: "Software Integrity",
          affectedComponent: file.name,
          remediation: "Sign release executables and installers using a trusted code-signing certificate with timestamping.",
          location: file.name,
          excerpt: `Format=${summary.format}, CodeSignature=absent`,
        })
      );
    }

    if (summary.hardening.stackCanary === "not_detected" && summary.format !== "Unknown" && summary.format !== "Firmware/Archive") {
      findings.push(
        buildUnifiedFinding({
          runId,
          domain,
          title: "Stack Canary Protection Not Detected",
          description: `Standard stack-smashing protector symbols were not observed in "${file.name}".`,
          severity: "low",
          cvssScore: 4.3,
          confidence: 72,
          verificationStatus: "potential",
          origin: "binary_parser",
          cweId: "CWE-121",
          owaspCategory: "Binary Hardening",
          affectedComponent: file.name,
          remediation: "Compile C/C++ targets with -fstack-protector-strong (GCC/Clang) or /GS (MSVC).",
          location: file.name,
          excerpt: `Format=${summary.format}, StackCanary=not_detected`,
        })
      );
    }

    if (dangerousImports.length > 0) {
      findings.push(
        buildUnifiedFinding({
          runId,
          domain,
          title: `Unsafe Legacy C/POSIX Symbols Referenced (${dangerousImports.join(", ")})`,
          description: `Static symbol/string inspection of "${file.name}" found references to unbounded C library functions (${dangerousImports.join(", ")}).`,
          severity: dangerousImports.includes("gets") || dangerousImports.includes("system") ? "high" : "medium",
          cvssScore: dangerousImports.includes("gets") ? 7.5 : 5.6,
          confidence: 78,
          verificationStatus: "potential",
          origin: "binary_parser",
          cweId: "CWE-676",
          owaspCategory: "Memory Safety",
          affectedComponent: file.name,
          remediation: "Replace unbounded C functions with bounds-checked alternatives (snprintf, strlcpy, fgets) and audit call sites.",
          location: file.name,
          excerpt: `Referenced symbols: ${dangerousImports.join(", ")}`,
        })
      );
    }

    if (entropy >= 7.2) {
      findings.push(
        buildUnifiedFinding({
          runId,
          domain,
          title: "High Artifact Entropy Indicates Packing, Compression, or Obfuscation",
          description: `Shannon entropy of "${file.name}" is ${entropy}/8.0, indicating packed or encrypted payload sections that impede static verification.`,
          severity: "info",
          cvssScore: 2.5,
          confidence: 85,
          verificationStatus: "informational",
          origin: "binary_parser",
          cweId: "CWE-506",
          owaspCategory: "Binary Integrity",
          affectedComponent: file.name,
          remediation: "Verify build provenance against CI build manifests and inspect unpacked build artifacts.",
          location: file.name,
          excerpt: `Shannon Entropy=${entropy}, Size=${buf.length} bytes`,
        })
      );
    }

    // Additional ELF/PE/Firmware hardening & provenance findings
    if (summary.format === "ELF" && extNotes.elfHasRpath) {
      findings.push(
        buildUnifiedFinding({
          runId,
          domain,
          title: "ELF Binary Contains RPATH/RUNPATH Library Search Path Risk",
          description: `The ELF binary "${file.name}" references RPATH/RUNPATH or relative/writable library paths, which may permit shared-library hijacking if untrusted directories are writable.`,
          severity: "medium",
          cvssScore: 6.2,
          confidence: 80,
          verificationStatus: "potential",
          origin: "binary_parser",
          cweId: "CWE-426",
          owaspCategory: "Binary Hardening",
          affectedComponent: file.name,
          remediation: "Remove insecure RPATH/RUNPATH entries (prefer standard system library paths or strictly owned read-only directories).",
          location: file.name,
          excerpt: `ELF RPATH/RUNPATH indicator in ${file.name}`,
        })
      );
    }

    if (summary.format === "PE" && extNotes.peCfgEnabled === false) {
      findings.push(
        buildUnifiedFinding({
          runId,
          domain,
          title: "Windows PE Binary Missing Control Flow Guard (CFG)",
          description: `IMAGE_DLLCHARACTERISTICS_GUARD_CF (0x4000) is disabled in "${file.name}", weakening indirect-call integrity protection.`,
          severity: "low",
          cvssScore: 4.5,
          confidence: 92,
          verificationStatus: "confirmed",
          origin: "binary_parser",
          cweId: "CWE-119",
          owaspCategory: "Binary Hardening",
          affectedComponent: file.name,
          remediation: "Compile and link Windows executables with /guard:cf (and /HIGHENTROPYVA on 64-bit targets).",
          location: file.name,
          excerpt: `PE GUARD_CF=disabled, HighEntropyVA=${extNotes.peHighEntropyVa ? "enabled" : "disabled"}`,
        })
      );
    }

    if (summary.format === "Firmware/Archive" && (extNotes.embeddedElfCount ?? 0) > 0) {
      findings.push(
        buildUnifiedFinding({
          runId,
          domain,
          title: `Firmware Image Contains ${extNotes.embeddedElfCount} Embedded Unencrypted ELF Binary Header(s)`,
          description: `Static signature carving located ${extNotes.embeddedElfCount} embedded ELF executable header(s) inside "${file.name}". Extract with unsquashfs/binwalk in an isolated lab to audit individual service daemons.`,
          severity: "info",
          cvssScore: 3.0,
          confidence: 90,
          verificationStatus: "informational",
          origin: "binary_parser",
          cweId: "CWE-200",
          owaspCategory: "Firmware & Software Supply Chain",
          affectedComponent: file.name,
          remediation: "Unpack firmware root filesystem in an isolated environment and run ELF hardening + SBOM checks on extracted daemons.",
          location: file.name,
          excerpt: `Embedded ELF headers detected: ${extNotes.embeddedElfCount}`,
        })
      );
    }

    // Check embedded cleartext management protocols / credentials in firmware/binary strings
    const cleartextProto = strings.find((s) => /\b(?:telnetd|utelnetd|http:\/\/(?:10\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.|api\.|update\.)[^\s"']{4,})/i.test(s));
    if (cleartextProto) {
      findings.push(
        buildUnifiedFinding({
          runId,
          domain,
          title: "Cleartext Network Endpoint or Legacy Telnet Service Referenced in Binary/Firmware",
          description: `Static string extraction from "${file.name}" found references to cleartext HTTP endpoints or legacy Telnet daemon invocation.`,
          severity: "medium",
          cvssScore: 6.1,
          confidence: 82,
          verificationStatus: "potential",
          origin: "binary_parser",
          cweId: "CWE-319",
          owaspCategory: "Insecure Network Communication",
          affectedComponent: file.name,
          remediation: "Disable telnetd in production firmware builds and migrate update/API endpoints to authenticated HTTPS with certificate pinning.",
          location: file.name,
          excerpt: cleartextProto.slice(0, 120),
        })
      );
    }

    // Check embedded hardcoded credentials in firmware/binary strings
    const secretHit = strings.find(
      (s) =>
        /(?:AKIA[0-9A-Z]{16}|-----BEGIN [A-Z ]*PRIVATE KEY-----|root:\$[156]\$|(?:admin_password|telnet_password|api_secret|default_pass)=[^\s]{5,})/i.test(
          s
        )
    );
    if (secretHit) {
      findings.push(
        buildUnifiedFinding({
          runId,
          domain,
          title: "Hardcoded Credential or Private Key Embedded in Binary/Firmware",
          description: `Static string extraction identified embedded credential material inside "${file.name}".`,
          severity: "critical",
          cvssScore: 9.2,
          confidence: 91,
          verificationStatus: "confirmed",
          origin: "binary_parser",
          cweId: "CWE-798",
          owaspCategory: "Firmware & Software Supply Chain",
          affectedComponent: file.name,
          remediation: "Remove embedded credentials from firmware/binary images and provision device-unique credentials at runtime.",
          location: file.name,
          excerpt: secretHit.slice(0, 40) + "...[MASKED]",
        })
      );
    }
  }

  return {
    findings,
    binarySummaries,
    filesAnalyzed: files.length,
    bytesAnalyzed,
  };
}
