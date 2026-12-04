<script setup lang="ts">
import { computed, ref } from 'vue'
import type { FindingDetail, FindingRow } from '@/types/network'
import { humanizeError } from '@/composables/useTauri'
import { formatBytes } from '@/utils/format'
import { SEVERITY_CHIP, SEVERITY_LABEL, findingPlace, resultChip } from './findings'
import { OUTPUT_CAP, wasCut } from './scan'

const props = defineProps<{
  finding: FindingRow
  /** Fetch everything the finding says. The list it is in answers a
   *  second request for the same finding from what the first one got. */
  load: (finding: FindingRow) => Promise<FindingDetail>
}>()

const open = ref(false)
const detail = ref<FindingDetail | null>(null)
const loading = ref(false)
const problem = ref<string | null>(null)

const compliance = computed(() => props.finding.kind === 'compliance')

/** What the row's mark says: the severity, or how a compliance check came
 *  out. */
const mark = computed(() =>
  compliance.value
    ? { text: props.finding.result ?? 'CHECK', chip: resultChip(props.finding.result) }
    : {
        text: SEVERITY_LABEL[props.finding.severity],
        chip: SEVERITY_CHIP[props.finding.severity],
      },
)

async function fetchDetail() {
  loading.value = true
  problem.value = null
  try {
    detail.value = await props.load(props.finding)
  } catch (e) {
    problem.value = humanizeError(e instanceof Error ? e.message : String(e))
  } finally {
    loading.value = false
  }
}

function toggle() {
  open.value = !open.value
  if (open.value && !detail.value && !loading.value) void fetchDetail()
}

const plugin = computed(() => detail.value?.plugin ?? null)

/** The scores a plugin has, newest scheme first. */
const scores = computed(() => {
  const p = plugin.value
  if (!p) return []
  const rows: { label: string; score: string; vector: string | null; temporal: string | null }[] =
    []
  if (p.cvss3_base_score) {
    rows.push({
      label: 'CVSS v3',
      score: p.cvss3_base_score,
      vector: p.cvss3_vector ?? null,
      temporal: p.cvss3_temporal_score ?? null,
    })
  }
  if (p.cvss_base_score) {
    rows.push({
      label: 'CVSS v2',
      score: p.cvss_base_score,
      vector: p.cvss_vector ?? null,
      temporal: p.cvss_temporal_score ?? null,
    })
  }
  return rows
})

/** Whether an exploit exists and where, in a few plain statements. */
const exploit = computed(() => {
  const p = plugin.value
  if (!p) return []
  const lines: string[] = []
  if (p.exploit_available === true) lines.push('An exploit is available.')
  else if (p.exploit_available === false) lines.push('No exploit is known.')
  if (
    p.exploitability_ease &&
    !/^(no known )?exploits are (not )?available$/i.test(p.exploitability_ease)
  ) {
    lines.push(`${p.exploitability_ease}.`)
  }
  if (p.exploit_frameworks?.length) {
    const named = p.metasploit_name ? ` (Metasploit: ${p.metasploit_name})` : ''
    lines.push(`In ${p.exploit_frameworks.join(', ')}${named}.`)
  }
  if (p.exploited_by_malware) lines.push('Used by malware.')
  if (p.known_exploited) {
    lines.push(`On CISA's list of exploited vulnerabilities since ${p.known_exploited}.`)
  }
  return lines
})

/** Dates worth a line each. */
const dates = computed(() => {
  const p = plugin.value
  if (!p) return []
  return [
    ['Disclosed', p.vuln_publication_date],
    ['Patch published', p.patch_publication_date],
    ['Plugin published', p.plugin_publication_date],
    ['Plugin updated', p.plugin_modification_date],
    ['First found', detail.value?.first_found],
    ['Last found', detail.value?.last_found],
  ].filter((row): row is [string, string] => Boolean(row[1]))
})

/** The plugin rates itself differently from the scan: say so. */
const recast = computed(() => {
  const own = plugin.value?.risk_factor
  if (!own || compliance.value) return null
  const now = SEVERITY_LABEL[props.finding.severity]
  const same = own === now || (own === 'None' && now === 'Info')
  return same ? null : own
})
</script>

<!-- One finding: a row that says what, where and how severe, and on request
     everything the scan said. The texts are fetched when the row is first
     opened, never with the list. -->
<template>
  <li data-test="finding" :class="finding.display === 'dimmed' ? 'opacity-60' : ''">
    <button
      class="flex w-full items-start gap-2 rounded-md px-1.5 py-1.5 text-left transition-colors hover:bg-bg-elevated"
      :aria-expanded="open"
      @click="toggle"
    >
      <span
        class="mt-px w-[62px] shrink-0 rounded px-1 py-px text-center text-[10px] leading-4 font-medium tracking-wide uppercase"
        :class="mark.chip"
      >
        {{ mark.text }}
      </span>
      <span class="min-w-0 flex-1">
        <span class="block text-xs leading-snug text-text-primary">{{ finding.name }}</span>
        <span class="mt-0.5 block text-[11px] leading-relaxed text-text-muted">
          <span class="font-mono">{{ findingPlace(finding) }}</span>
          <!-- The space is said, not typed: a template drops one it starts with. -->
          <template v-if="finding.service && finding.port">{{ ` ${finding.service}` }}</template>
          <template v-if="finding.cvss !== null"> · CVSS {{ finding.cvss.toFixed(1) }}</template>
          <template v-if="finding.exploit">
            · <span class="text-alert">exploit available</span></template
          >
          <template v-if="finding.cves.length">
            · {{ finding.cves.length === 1 ? finding.cves[0] : `${finding.cves.length} CVEs` }}
          </template>
        </span>
      </span>
    </button>

    <div v-if="open" class="mt-1 mb-2 ml-2 border-l border-border pl-3 text-xs" data-test="detail">
      <p v-if="loading" class="py-1 text-text-muted">Loading…</p>
      <div v-else-if="problem" role="alert" class="py-1 leading-relaxed text-alert">
        Couldn’t load this finding: {{ problem }}
        <button
          class="ml-1 text-accent underline decoration-accent/40 underline-offset-2 hover:text-text-primary"
          @click="fetchDetail"
        >
          Try again
        </button>
      </div>
      <div v-else-if="detail && plugin" class="space-y-2.5 leading-relaxed text-text-secondary">
        <p v-if="plugin.synopsis" class="text-text-primary">{{ plugin.synopsis }}</p>

        <dl class="grid grid-cols-[5.5rem_1fr] gap-x-2 gap-y-1">
          <template v-if="compliance">
            <template v-if="detail.actual_value">
              <dt class="text-text-muted">Found</dt>
              <dd class="font-mono break-words whitespace-pre-wrap text-text-primary">
                {{ detail.actual_value }}
              </dd>
            </template>
            <template v-if="plugin.policy_value">
              <dt class="text-text-muted">Policy asks</dt>
              <dd class="font-mono break-words whitespace-pre-wrap">{{ plugin.policy_value }}</dd>
            </template>
            <template v-if="plugin.audit_file">
              <dt class="text-text-muted">Audit</dt>
              <dd class="break-all">{{ plugin.audit_file }}</dd>
            </template>
          </template>
          <template v-for="row in scores" :key="row.label">
            <dt class="text-text-muted">{{ row.label }}</dt>
            <dd>
              <span class="text-text-primary">{{ row.score }}</span>
              <template v-if="row.temporal"> (temporal {{ row.temporal }})</template>
              <span v-if="row.vector" class="block font-mono text-[11px] break-all text-text-muted">
                {{ row.vector }}
              </span>
            </dd>
          </template>
          <template v-if="plugin.vpr_score">
            <dt class="text-text-muted">VPR</dt>
            <dd>{{ plugin.vpr_score }}</dd>
          </template>
          <template v-if="recast">
            <dt class="text-text-muted">Rated</dt>
            <dd>
              {{ SEVERITY_LABEL[finding.severity] }} in this scan; the plugin rates itself
              {{ recast }}
            </dd>
          </template>
          <template v-if="exploit.length">
            <dt class="text-text-muted">Exploit</dt>
            <dd :class="finding.exploit ? 'text-text-primary' : ''">{{ exploit.join(' ') }}</dd>
          </template>
          <template v-if="plugin.unsupported_by_vendor">
            <dt class="text-text-muted">Support</dt>
            <dd class="text-text-primary">The software is no longer maintained by its maker.</dd>
          </template>
          <template v-if="plugin.cves?.length">
            <dt class="text-text-muted">CVE</dt>
            <dd class="font-mono text-[11px] break-words text-text-primary">
              {{ plugin.cves.join(', ') }}
            </dd>
          </template>
          <dt class="text-text-muted">Where</dt>
          <dd>
            <span class="font-mono text-text-primary">{{ findingPlace(detail) }}</span>
            <template v-if="detail.service && detail.port"> ({{ detail.service }})</template>
          </dd>
          <template v-for="[label, date] in dates" :key="label">
            <dt class="text-text-muted">{{ label }}</dt>
            <dd>{{ date }}</dd>
          </template>
        </dl>

        <div v-if="plugin.description">
          <div class="mb-0.5 text-text-muted">What it is</div>
          <p class="whitespace-pre-line">{{ plugin.description }}</p>
        </div>
        <div v-if="plugin.solution">
          <div class="mb-0.5 text-text-muted">What to do</div>
          <p class="whitespace-pre-line text-text-primary">{{ plugin.solution }}</p>
        </div>
        <div v-if="detail.output">
          <div class="mb-0.5 text-text-muted">What the scan saw on this device</div>
          <pre
            class="max-h-72 overflow-auto rounded-md bg-bg-primary px-2 py-1.5 font-mono text-[11px] leading-relaxed whitespace-pre-wrap"
            >{{ detail.output }}</pre
          >
          <p v-if="wasCut(detail.output_bytes)" class="mt-1 text-[11px] text-text-muted">
            The first {{ formatBytes(OUTPUT_CAP) }} of {{ formatBytes(detail.output_bytes) }}. The
            rest is in {{ detail.source }}.
          </p>
        </div>
        <div v-if="plugin.see_also?.length || plugin.xrefs?.length || plugin.bids?.length">
          <div class="mb-0.5 text-text-muted">References</div>
          <ul class="space-y-0.5 font-mono text-[11px] break-all">
            <li v-for="link in plugin.see_also ?? []" :key="link" class="select-text">
              {{ link }}
            </li>
            <li v-if="plugin.xrefs?.length || plugin.bids?.length" class="break-words">
              {{
                [...(plugin.xrefs ?? []), ...(plugin.bids ?? []).map((b) => `BID:${b}`)].join(', ')
              }}
            </li>
          </ul>
        </div>
        <p class="text-[11px] text-text-muted">
          {{ detail.tool }} plugin {{ plugin.plugin_id
          }}<template v-if="plugin.family"> · {{ plugin.family }}</template> · from
          <span class="font-mono">{{ finding.sources.join(', ') }}</span>
        </p>
      </div>
    </div>
  </li>
</template>
