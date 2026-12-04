<script setup lang="ts">
import { computed, ref } from 'vue'
import type { FindingDetail, FindingRow } from '@/types/network'
import FindingItem from './FindingItem.vue'

const props = defineProps<{
  findings: FindingRow[]
  load: (finding: FindingRow) => Promise<FindingDetail>
}>()

/** How many findings are put on the page at a time. A credentialed scan or
 *  an audit leaves hundreds on one device, and every row drawn costs. */
const PAGE = 25

const limit = ref(PAGE)
const shown = computed(() => props.findings.slice(0, limit.value))
const held = computed(() => props.findings.length - shown.value.length)
</script>

<!-- Findings a page at a time: the rest is one click away, and is not in
     the page until it is asked for. -->
<template>
  <ul class="space-y-0.5">
    <FindingItem v-for="finding in shown" :key="finding.id" :finding="finding" :load="load" />
  </ul>
  <button
    v-if="held > 0"
    class="mt-1.5 ml-1.5 text-xs text-accent underline decoration-accent/40 underline-offset-2 transition-colors hover:text-text-primary"
    data-test="more"
    @click="limit += PAGE"
  >
    Show {{ Math.min(PAGE, held) }} more ({{ held }} not shown)
  </button>
</template>
