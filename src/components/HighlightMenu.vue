<script setup lang="ts">
import { computed, nextTick, ref } from 'vue'
import { useHighlightsStore, type Held, type Picked } from '@/stores/highlights'
import { humanizeError } from '@/composables/useTauri'
import type { Highlight } from '@/types/project'
import ChipButton from './ui/ChipButton.vue'
import Icon from './ui/Icon.vue'
import InlineEdit from './ui/InlineEdit.vue'

const props = withDefaults(
  defineProps<{
    /** What the menu adds: a device, the connection between two devices,
     *  or everything a selection of several holds. */
    target: { hostId: number } | { link: [number, number] } | Picked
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

/** The target as devices and connections, however many of each. */
const picked = computed<Picked>(() => {
  const target = props.target
  if ('hostId' in target) return { hostIds: [target.hostId], links: [] }
  if ('link' in target) return { hostIds: [], links: [target.link] }
  return target
})
const several = computed(() => picked.value.hostIds.length + picked.value.links.length > 1)

/** Whether a highlight holds all of it, some of it (which only several
 *  things can be), or none. */
function held(highlight: Highlight): Held {
  return highlights.holds(highlight.id, picked.value)
}

/** What a screen reader hears for a row: ticked, not, or partly. */
const CHECKED: Record<Held, 'true' | 'false' | 'mixed'> = {
  all: 'true',
  none: 'false',
  some: 'mixed',
}

/** How many highlights all of it is in already, for the button to say so. */
const memberships = computed(
  () => highlights.list.filter((highlight) => held(highlight) === 'all').length,
)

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

/** Put it in the highlight, or take it out if all of it is in: of several
 *  things, a click first completes a highlight that holds only some. The
 *  menu stays open: the same thing often belongs in more than one. */
async function toggle(highlight: Highlight) {
  problem.value = null
  try {
    if (held(highlight) === 'all') await highlights.removeAll(highlight.id, picked.value)
    else await highlights.addAll(highlight.id, picked.value)
  } catch (e) {
    report(e)
  }
}

/** Start a highlight with it in. One that starts with something in it is
 *  shown, not opened for adding to, so the canvas stays as clickable as it was. */
async function create(name: string) {
  naming.value = false
  problem.value = null
  try {
    await highlights.create(name, picked.value)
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
     connection is in one already, and a way to start a new one with it. For
     a selection of several, a highlight that holds only some of them shows
     a dash in place of the tick. -->
<template>
  <div ref="root" class="relative" @keydown="onKeydown">
    <ChipButton
      aria-haspopup="menu"
      :aria-expanded="open"
      :title="
        memberships > 0
          ? `In ${memberships} ${memberships === 1 ? 'highlight' : 'highlights'}`
          : `Put ${several ? 'them' : 'it'} in a saved highlight, to pull up again later`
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
        <p
          v-if="picked.links.length > 0"
          class="px-2 py-1.5 text-xs leading-relaxed text-text-muted"
        >
          {{
            several
              ? 'A connection goes in whole: everything its two devices said to each other.'
              : 'The whole connection: everything these two devices said to each other.'
          }}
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
            :aria-checked="CHECKED[held(highlight)]"
            :class="ITEM"
            @click="toggle(highlight)"
          >
            <span class="flex h-3.5 w-3.5 shrink-0 items-center justify-center text-accent">
              <Icon v-if="held(highlight) === 'all'" name="check" />
              <Icon v-else-if="held(highlight) === 'some'" name="dash" />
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
