import type { ManifestAuditFinding } from "./types.ts";

function levelFor(sev: ManifestAuditFinding["severity"]): "error" | "warning" | "note" {
  if (sev === "critical" || sev === "high") return "error";
  if (sev === "medium") return "warning";
  return "note";
}

export function buildSarifReport(filePath: string, findings: ManifestAuditFinding[], version = "0.1.0"): Record<string, unknown> {
  const rulesMap = new Map<string, Record<string, unknown>>();
  for (const f of findings) {
    if (!rulesMap.has(f.ruleId)) {
      rulesMap.set(f.ruleId, {
        id: f.ruleId,
        name: f.code,
        shortDescription: { text: f.code },
        help: { text: f.remediation },
      });
    }
  }

  return {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: "IdemSeal",
            version,
            informationUri: "https://github.com/krishna-bairagi/idemseal",
            rules: Array.from(rulesMap.values()),
          },
        },
        results: findings.map((f, idx) => ({
          ruleId: f.ruleId,
          level: levelFor(f.severity),
          message: { text: `${f.message} Remediation: ${f.remediation}` },
          locations: [
            {
              physicalLocation: {
                artifactLocation: { uri: f.filePath ?? filePath },
                region: { startLine: 1 },
              },
            },
          ],
          properties: {
            toolName: f.toolName,
            code: f.code,
            severity: f.severity,
          },
        })),
      },
    ],
  };
}
