import type { Finding } from '@/types/network'

type Severity = Finding['severity']

/** Most severe first. */
const SEVERITY_ORDER: Severity[] = ['high', 'medium', 'info']

/** The dot a finding of each severity is marked with. */
export const SEVERITY_COLOR: Record<Severity, string> = {
  high: 'bg-alert',
  medium: 'bg-warn',
  info: 'bg-text-muted',
}

function countBySeverity(findings: Finding[]): Record<Severity, number> {
  const counts: Record<Severity, number> = { high: 0, medium: 0, info: 0 }
  for (const finding of findings) counts[finding.severity]++
  return counts
}

/** "2 high · 1 medium", leaving out the severities with nothing in them. */
export function severitySummary(findings: Finding[]): string {
  const counts = countBySeverity(findings)
  return SEVERITY_ORDER.filter((severity) => counts[severity] > 0)
    .map((severity) => `${counts[severity]} ${severity}`)
    .join(' · ')
}

/** The most severe thing present, for the one dot that stands for them all. */
export function topSeverity(findings: Finding[]): Severity {
  const counts = countBySeverity(findings)
  return SEVERITY_ORDER.find((severity) => counts[severity] > 0) ?? 'info'
}
