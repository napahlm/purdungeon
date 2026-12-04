import type { FindingRow, Severity } from '@/types/network'

/** Most severe first: the order findings are listed and counted in. */
export const SEVERITIES: Severity[] = [4, 3, 2, 1, 0]

export const SEVERITY_LABEL: Record<Severity, string> = {
  4: 'Critical',
  3: 'High',
  2: 'Medium',
  1: 'Low',
  0: 'Info',
}

/**
 * How each severity is marked. The two colours kept for findings go to the
 * two severities that are one: critical is the alert colour and high the
 * warning colour, here as on the canvas and in the sidebar. What is below
 * them is told apart by weight, not by a colour of its own.
 */
export const SEVERITY_CHIP: Record<Severity, string> = {
  4: 'bg-alert text-bg-primary',
  3: 'bg-warn text-bg-primary',
  2: 'border border-border-strong text-text-primary',
  1: 'border border-border text-text-secondary',
  0: 'border border-border/60 text-text-muted',
}

/** How a compliance check came out, worst first. */
const RESULT_ORDER = ['FAILED', 'ERROR', 'WARNING', 'PASSED']

/** The mark of a compliance result, in the same two colours. */
export function resultChip(result: string | null): string {
  if (result === 'FAILED') return SEVERITY_CHIP[3]
  if (result === 'WARNING' || result === 'ERROR') return SEVERITY_CHIP[2]
  return SEVERITY_CHIP[0]
}

/** A device's findings, sorted into what its panel shows apart. */
export interface FindingGroups {
  /** Weaknesses a scan rated low or worse, most severe first. */
  vulnerabilities: FindingRow[]
  /** What a scan only reports: informational plugins. Folded away. */
  informational: FindingRow[]
  /** The checks of a compliance audit, failed first. Folded away. */
  compliance: FindingRow[]
  /** What only hidden files report: out of the picture, and so out of the
   *  counts, but still what the project holds. Folded away. */
  hidden: FindingRow[]
  /** How many of each severity are showing, critical first. */
  counts: { severity: Severity; count: number }[]
}

function resultRank(finding: FindingRow): number {
  const rank = RESULT_ORDER.indexOf(finding.result ?? '')
  return rank === -1 ? RESULT_ORDER.length : rank
}

/** Sort a device's findings into the groups its panel shows. The order
 *  within a group is the backend's: most severe first, then by score. */
export function groupFindings(findings: FindingRow[]): FindingGroups {
  const groups: FindingGroups = {
    vulnerabilities: [],
    informational: [],
    compliance: [],
    hidden: [],
    counts: [],
  }
  const counts = new Map<Severity, number>()
  for (const finding of findings) {
    if (finding.display === 'hidden') {
      groups.hidden.push(finding)
    } else if (finding.kind === 'compliance') {
      groups.compliance.push(finding)
    } else {
      counts.set(finding.severity, (counts.get(finding.severity) ?? 0) + 1)
      if (finding.severity === 0) groups.informational.push(finding)
      else groups.vulnerabilities.push(finding)
    }
  }
  groups.compliance.sort((a, b) => resultRank(a) - resultRank(b))
  groups.counts = SEVERITIES.filter((severity) => counts.has(severity)).map((severity) => ({
    severity,
    count: counts.get(severity)!,
  }))
  return groups
}

/** "2 failed · 1 warning · 14 passed", leaving out what did not occur. */
export function complianceSummary(checks: FindingRow[]): string {
  const words: Record<string, string> = {
    FAILED: 'failed',
    ERROR: 'not checked',
    WARNING: 'to review',
    PASSED: 'passed',
  }
  return RESULT_ORDER.map((result) => ({
    result,
    count: checks.filter((check) => check.result === result).length,
  }))
    .filter(({ count }) => count > 0)
    .map(({ result, count }) => `${count} ${words[result]}`)
    .join(' · ')
}

/** Where a finding was found: `102/tcp`, or the device as a whole. */
export function findingPlace(finding: { port: number; protocol: string }): string {
  if (finding.port === 0) return 'device'
  return finding.protocol ? `${finding.port}/${finding.protocol}` : String(finding.port)
}
