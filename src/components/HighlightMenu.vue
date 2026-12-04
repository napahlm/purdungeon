<script setup lang="ts">
import { computed, nextTick, ref } from 'vue'
import { useHighlightsStore } from '@/stores/highlights'
import { humanizeError } from '@/composables/useTauri'
import type { Highlight } from '@/types/project'
import ChipButton from './ui/ChipButton.vue'
import Icon from './ui/Icon.vue'
import InlineEdit from './ui/InlineEdit.vue'

const props = withDefaults(
  defineProps<{
    /** What the menu adds: a device, or the connection between two devices. */
    target: { hostId: number } | { link: [number, number] }
    /** The edge of the button the menu lines up with, so it stays inside
     *  the panel it opens in. */
    align?: 'left' | 'right'
  }>(),
  { align: 'right' },
)

const highlights = useHighlightsStore()

const open = ref(false)
// The last row has turned into a field for the name of a new highlight.
const naming = ref(false)
const problem = ref<string | null>(null)
const root = ref<HTMLElement | null>(null)
const menu = ref<HTMLElement | null>(null)

function has(highlight: Highlight): boolean {
  const target = props.target
  return 'hostId' in target
    ? highlights.hasHost(highlight.id, target.hostId)
    : highlights.hasLink(highlight.id, target.link[0], target.link[1])
}

/** How many highlights it is in already, for the button to say so. */
const memberships = computed(() => highlights.list.filter(has).length)

function report(e: unknown) {
  problem.value = humanizeError(e instanceof Error ? e.message : String(e))
}

function items(): HTMLElement[] {
  return [...(menu.value?.querySelectorAll<HTMLElement>('[data-item]') ?? [])]
}

async function show() {
  open.value = true
  naming.value = false
  problem.value = null
  await nextTick()
  items()[0]?.focus()
}

function hide(refocus: boolean) {
  open.value = false
  naming.value = false
  if (refocus) root.value?.querySelector('button')?.focus()
}

function onKeydown(event: KeyboardEvent) {
  if (!open.value) return
  if (event.key === 'Escape') {
    // This Escape closes the menu and nothing else: the window's own would
    // go on to clear the selection the menu belongs to.
    event.preventDefault()
    event.stopPropagation()
    hide(true)
  } else if ((event.key === 'ArrowDown' || event.key === 'ArrowUp') && !naming.value) {
    event.preventDefault()
    const all = items()
    const at = all.findIndex((item) => item === document.activeElement)
    const next = at + (event.key === 'ArrowDown' ? 1 : -1)
    all[(next + all.length) % all.length]?.focus()
  }
}

/** Put it in the highlight, or take it out if it is in. The menu stays
 *  open: the same thing often belongs in more than one. */
async function toggle(highlight: Highlight) {
  problem.value = null
  const target = props.target
  try {
    if ('hostId' in target) await highlights.toggleHost(highlight.id, target.hostId)
    else await highlights.toggleLink(highlight.id, target.link[0], target.link[1])
  } catch (e) {
    report(e)
  }
}

/** Start a highlight with it in. One that starts with something in it is
 *  shown, not opened for adding to, so the canvas stays as clickable as it was. */
async function create(name: string) {
  naming.value = false
  problem.value = null
  const target = props.target
  try {
    await highlights.create(
      name,
      'hostId' in target ? { hostIds: [target.hostId] } : { links: [target.link] },
    )
    hide(false)
  } catch (e) {
    report(e)
  }
}

/** Leaving the field keeps a name that was typed and lets an empty one go. */
function leaveNaming(name: string) {
  if (name.trim() === '') naming.value = false
  else void create(name)
}

async function stopNaming() {
  naming.value = false
  await nextTick()
  const all = items()
  all[all.length - 1]?.focus()
}

const ITEM =
  'flex w-full items-center gap-2 rounded-md px-2 py-1.5 text-left text-xs text-text-secondary ' +
  'transition-colors hover:bg-bg-secondary hover:text-text-primary'
</script>

<!-- "Add to highlight": the saved highlights, ticked where this device or
     connection is in one already, and a way to start a new one with it. -->
<template>
  <div ref="root" class="relative" @keydown="onKeydown">
    <ChipButton
      aria-haspopup="menu"
      :aria-expanded="open"
      :title="
        memberships > 0
          ? `In ${memberships} ${memberships === 1 ? 'highlight' : 'highlights'}`
          : 'Put it in a saved highlight, to pull up again later'
      "
      @click="open ? hide(false) : show()"
    >
      <Icon name="star" :class="memberships > 0 ? 'text-accent' : ''" />
      Add to highlight
      <Icon name="chevronDown" class="text-text-muted" />
    </ChipButton>

    <template v-if="open">
      <div class="fixed inset-0 z-30" @click="hide(false)" />
      <div
        ref="menu"
        role="menu"
        class="absolute top-full z-40 mt-1 w-64 rounded-lg border border-border bg-bg-elevated p-1 shadow-lg"
        :class="align === 'left' ? 'left-0' : 'right-0'"
      >
        <p v-if="'link' in target" class="px-2 py-1.5 text-xs leading-relaxed text-text-muted">
          The whole connection: everything these two devices said to each other.
        </p>
        <p
          v-else-if="highlights.list.length === 0"
          class="px-2 py-1.5 text-xs leading-relaxed text-text-muted"
        >
          No highlights yet.
        </p>

        <div class="max-h-56 overflow-y-auto">
          <button
            v-for="highlight in highlights.list"
            :key="highlight.id"
            type="button"
            role="menuitemcheckbox"
            data-item
            :aria-checked="has(highlight)"
            :class="ITEM"
            @click="toggle(highlight)"
          >
            <span class="flex h-3.5 w-3.5 shrink-0 items-center justify-center text-accent">
              <Icon v-if="has(highlight)" name="check" />
            </span>
            <span class="min-w-0 flex-1 truncate" :title="highlight.name">{{
              highlight.name
            }}</span>
          </button>
        </div>

        <div v-if="highlights.list.length > 0" class="my-1 h-px bg-border" />
        <div v-if="naming" class="flex h-7 items-center px-1">
          <InlineEdit
            value=""
            label="Name for the new highlight"
            placeholder="Name it, then press Enter"
            @save="create"
            @leave="leaveNaming"
            @cancel="stopNaming"
          />
        </div>
        <button v-else type="button" role="menuitem" data-item :class="ITEM" @click="naming = true">
          <span class="h-3.5 w-3.5 shrink-0" />
          New highlight…
        </button>

        <p v-if="problem" role="alert" class="px-2 py-1.5 text-xs leading-relaxed text-alert">
          {{ problem }}
        </p>
      </div>
    </template>
  </div>
</template>
