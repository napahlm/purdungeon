<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import { useTopologyStore } from '@/stores/topology'
import { useCaptureStore } from '@/stores/capture'
import { useAppStore } from '@/stores/app'
import { humanizeError, useTauri } from '@/composables/useTauri'
import type { Question } from '@/types/network'

const topology = useTopologyStore()
const captureStore = useCaptureStore()
const appStore = useAppStore()
const { answerQuestion } = useTauri()

const open = ref(false)
// The question whose answer is being applied, and what went wrong if it failed.
const busyKey = ref<string | null>(null)
const error = ref<string | null>(null)

const questions = computed(() => topology.questions)
const unanswered = computed(() => topology.openQuestions.length)

// A file that leaves something open says so once, when it lands. Nothing
// waits on it: the default is already applied and the panel closes on any
// click outside.
watch(unanswered, (now, before) => {
  if (now > before) open.value = true
})
watch(
  () => questions.value.length,
  (n) => {
    if (n === 0) open.value = false
  },
)

/** The option the session is currently built on. */
function inForce(question: Question): string {
  return question.answer ?? question.default_option
}

async function choose(question: Question, optionId: string) {
  if (busyKey.value !== null || captureStore.running) return
  if (question.answer === optionId) return
  busyKey.value = question.key
  error.value = null
  try {
    await answerQuestion(question.key, optionId)
  } catch (e) {
    error.value = humanizeError(e instanceof Error ? e.message : String(e))
  } finally {
    busyKey.value = null
  }
}

/** Point at the device a question is about. */
function show(question: Question) {
  const hostId = question.host_ids.find((id) => topology.nodesByHostId.has(id))
  if (hostId === undefined) return
  appStore.activeView = 'topology'
  topology.selectNode(hostId)
  open.value = false
}

function canShow(question: Question): boolean {
  return question.host_ids.some((id) => topology.nodesByHostId.has(id))
}
</script>

<!-- The choices the files left open. Each has a default that is already
     applied, so this never blocks: answer what you know, skip the rest. -->
<template>
  <template v-if="questions.length > 0">
    <button
      class="mr-1 flex items-center gap-1.5 rounded-md px-2.5 py-1 text-xs transition-colors hover:bg-bg-elevated"
      :class="unanswered > 0 ? 'text-text-primary' : 'text-text-secondary'"
      :title="
        unanswered > 0
          ? 'The files left a few things open. Defaults are applied; answer if you know better.'
          : 'Every question has an answer. Open to change one.'
      "
      @click="open = !open"
    >
      <span
        class="inline-block h-1.5 w-1.5 rounded-full"
        :class="unanswered > 0 ? 'bg-warn' : 'bg-border-strong'"
      />
      {{
        unanswered > 0
          ? `${unanswered} ${unanswered === 1 ? 'question' : 'questions'}`
          : 'Questions'
      }}
    </button>

    <template v-if="open">
      <div class="fixed inset-0 z-30" @click="open = false" />
      <div
        class="absolute right-4 top-11 z-40 mt-1 flex max-h-[70vh] w-[28rem] flex-col overflow-hidden rounded-lg border border-border bg-bg-elevated shadow-lg"
      >
        <div class="border-b border-border px-4 py-3">
          <div class="text-xs font-medium uppercase tracking-wider text-text-muted">Questions</div>
          <p class="mt-1 text-xs leading-relaxed text-text-secondary">
            What the files could not settle. A default is already applied to each, so nothing waits
            on you: answer the ones you know.
          </p>
          <p v-if="captureStore.running" class="mt-1.5 text-xs leading-relaxed text-warn">
            Stop the live capture to answer.
          </p>
          <p v-if="error" class="mt-1.5 text-xs leading-relaxed text-alert">{{ error }}</p>
        </div>

        <div class="overflow-y-auto">
          <div
            v-for="question in questions"
            :key="question.key"
            class="border-b border-border/60 px-4 py-3 last:border-b-0"
          >
            <div class="flex items-start justify-between gap-3">
              <h3 class="text-sm font-medium leading-snug text-text-primary">
                {{ question.title }}
              </h3>
              <button
                v-if="canShow(question)"
                class="shrink-0 text-xs text-accent underline decoration-accent/40 underline-offset-2 transition-colors hover:text-text-primary"
                @click="show(question)"
              >
                Show
              </button>
            </div>
            <p class="mt-1 text-xs leading-relaxed text-text-secondary">{{ question.detail }}</p>

            <div class="mt-2.5 flex flex-col gap-1.5">
              <button
                v-for="option in question.options"
                :key="option.id"
                class="flex items-start gap-2.5 rounded-md border px-2.5 py-2 text-left transition-colors disabled:cursor-not-allowed disabled:opacity-60"
                :class="
                  inForce(question) === option.id
                    ? 'border-accent/60 bg-bg-secondary'
                    : 'border-border hover:border-border-strong hover:bg-bg-secondary'
                "
                :disabled="busyKey !== null || captureStore.running"
                @click="choose(question, option.id)"
              >
                <span
                  class="mt-1 flex h-3 w-3 shrink-0 items-center justify-center rounded-full border"
                  :class="
                    inForce(question) === option.id ? 'border-accent' : 'border-border-strong'
                  "
                >
                  <span
                    v-if="inForce(question) === option.id"
                    class="h-1.5 w-1.5 rounded-full bg-accent"
                  />
                </span>
                <span class="min-w-0 flex-1">
                  <span class="flex items-baseline justify-between gap-2">
                    <span class="truncate text-xs font-medium text-text-primary">{{
                      option.label
                    }}</span>
                    <span
                      v-if="inForce(question) === option.id"
                      class="shrink-0 text-xs text-text-muted"
                    >
                      {{
                        busyKey === question.key
                          ? 'Applying…'
                          : question.answer === null
                            ? 'Default, applied'
                            : 'Your answer'
                      }}
                    </span>
                  </span>
                  <span class="mt-0.5 block text-xs leading-relaxed text-text-muted">{{
                    option.description
                  }}</span>
                </span>
              </button>
            </div>
          </div>
        </div>
      </div>
    </template>
  </template>
</template>
