import { describe, expect, it } from 'vitest'
import { complianceSummary, findingPlace, groupFindings } from './findings'
import { finding } from './fixtures'

describe('sorting a device’s findings into what its panel shows apart', () => {
  // As the backend lists them: most severe first.
  const findings = [
    finding(1, { severity: 4 }),
    finding(2, { severity: 4 }),
    finding(3, { severity: 3 }),
    finding(4, { severity: 3, kind: 'compliance', result: 'PASSED' }),
    finding(5, { severity: 3, kind: 'compliance', result: 'FAILED' }),
    finding(6, { severity: 2, kind: 'compliance', result: 'WARNING' }),
    finding(7, { severity: 1 }),
    finding(8, { severity: 0 }),
    finding(9, { severity: 0 }),
    finding(10, { severity: 4, display: 'hidden' }),
    finding(11, { severity: 3, display: 'dimmed' }),
  ]
  const groups = groupFindings(findings)

  it('lists the weaknesses a scan rated, most severe first, and folds the rest', () => {
    expect(groups.vulnerabilities.map((f) => f.id)).toEqual([1, 2, 3, 7, 11])
    expect(groups.informational.map((f) => f.id)).toEqual([8, 9])
  })

  it('keeps an audit’s checks apart, the ones that failed first', () => {
    expect(groups.compliance.map((f) => f.result)).toEqual(['FAILED', 'WARNING', 'PASSED'])
    expect(complianceSummary(groups.compliance)).toBe('1 failed · 1 to review · 1 passed')
  })

  it('counts by severity what is showing: not an audit’s checks, not what hidden files say', () => {
    expect(groups.counts).toEqual([
      { severity: 4, count: 2 },
      { severity: 3, count: 2 },
      { severity: 1, count: 1 },
      { severity: 0, count: 2 },
    ])
    expect(groups.hidden.map((f) => f.id)).toEqual([10])
  })

  it('says where a finding was found', () => {
    expect(findingPlace({ port: 102, protocol: 'tcp' })).toBe('102/tcp')
    expect(findingPlace({ port: 0, protocol: 'tcp' })).toBe('device')
    expect(findingPlace({ port: 161, protocol: '' })).toBe('161')
  })
})
