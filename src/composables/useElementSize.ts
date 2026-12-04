import { onUnmounted, reactive, watch, type Ref } from 'vue'

/**
 * The size of an element as it is laid out, followed as it changes: zero by
 * zero while there is no element. For placing one floating thing clear of
 * another whose size depends on what it holds.
 */
export function useElementSize(target: Ref<HTMLElement | null>): {
  width: number
  height: number
} {
  const size = reactive({ width: 0, height: 0 })
  const measure = () => {
    size.width = target.value?.offsetWidth ?? 0
    size.height = target.value?.offsetHeight ?? 0
  }
  const observer = typeof ResizeObserver === 'undefined' ? null : new ResizeObserver(measure)
  watch(
    target,
    (el, was) => {
      if (was) observer?.unobserve(was)
      if (el) observer?.observe(el)
      measure()
    },
    { immediate: true, flush: 'post' },
  )
  onUnmounted(() => observer?.disconnect())
  return size
}
