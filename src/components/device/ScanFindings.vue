<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import { useTauri } from '@/composables/useTauri'
import type { FindingDetail, FindingRow } from '@/types/network'
import PanelSection from '../ui/PanelSection.vue'
import FindingList from './FindingList.vue'
import { SEVERITY_CHIP, SEVERITY_LABEL, complianceSummary, groupFindings } from './findings'

const props = defineProps<{ findings: FindingRow[] }>()

const { getFindingDetail } = useTauri()

const groups = computed(() => groupFindings(props.findings))

// What was fetched for a finding is kept while the list is the same list,
// so opening one again, or opening it after a live refresh of the panel,
// asks for nothing. A request that fails is not kept: it can be tried again.
const fetched = new Map<number, Promise<FindingDetail>>()
watch(
  () => props.findings.map((finding) => finding.id).join(','),
  () => fetched.clear(),
)

function load(finding: FindingRow): Promise<FindingDetail> {
  let request = fetched.get(finding.id)
  if (!request) {
    request = getFindingDetail(finding.id)
    fetched.set(finding.id, request)
    request.catch(() => fetched.delete(finding.id))
  }
  return request
}

/** The folds, closed until asked for: what is in them is not what the
 *  section is opened for. */
const open = ref({ informational: false, compliance: false, hidden: false })

const folds = computed(() =>
  [
    {
      key: 'informational' as const,
      label: 'Informational',
      note: 'what the scan reports without rating it',
      findings: groups.value.informational,
    },
    {
      key: 'compliance' as const,
      label: 'Compliance checks',
      note: complianceSummary(groups.value.compliance),
      findings: groups.value.compliance,
    },
    {
      key: 'hidden' as const,
      label: 'From hidden files',
      note: 'not counted above or marked on the canvas',
      findings: groups.value.hidden,
    },
  ].filter((fold) => fold.findings.length > 0),
)

/** What the section is called: how much there is, counting once what is
 *  listed and leaving out what hidden files say. */
const total = computed(() => props.findings.length - groups.value.hidden.length)
</script>

<!-- What vulnerability scans found on the device: how many of each severity
     at a glance, the weaknesses most severe first, and the rest folded
     away. Each finding opens to everything the scan said about it. -->
<template>
  <PanelSection :label="`Scan findings (${total})`">
    <div v-if="groups.counts.length" class="mb-2 flex flex-wrap gap-1.5" data-test="counts">
      <span
        v-for="{ severity, count } in groups.counts"
        :key="severity"
        class="rounded px-1.5 py-0.5 text-[11px] leading-4 font-medium"
        :class="SEVERITY_CHIP[severity]"
      >
        {{ count }} {{ SEVERITY_LABEL[severity] }}
      </span>
    </div>

    <FindingList
      v-if="groups.vulnerabilities.length"
      :findings="groups.vulnerabilities"
      :load="load"
    />
    <p v-else-if="total > 0" class="text-xs leading-relaxed text-text-muted">
      Nothing a scan rated low or worse.
    </p>

    <div v-for="fold in folds" :key="fold.key" class="mt-2" :data-test="`fold-${fold.key}`">
      <button
        class="flex w-full items-baseline gap-1.5 rounded-md px-1.5 py-1 text-left text-xs text-text-secondary transition-colors hover:bg-bg-elevated hover:text-text-primary"
        :aria-expanded="open[fold.key]"
        @click="open[fold.key] = !open[fold.key]"
      >
        <span class="w-2 shrink-0 text-text-muted">{{ open[fold.key] ? '▾' : '▸' }}</span>
        <span>{{ fold.label }} ({{ fold.findings.length }})</span>
        <span class="min-w-0 flex-1 truncate text-text-muted">{{ fold.note }}</span>
      </button>
      <div v-if="open[fold.key]" class="mt-0.5">
        <FindingList :findings="fold.findings" :load="load" />
      </div>
    </div>
  </PanelSection>
</template>
