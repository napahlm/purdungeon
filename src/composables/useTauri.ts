import { invoke } from '@tauri-apps/api/core'
import { listen } from '@tauri-apps/api/event'
import { open } from '@tauri-apps/plugin-dialog'
import type {
  Host,
  Connection,
  ImportResult,
  Imported,
  Inputs,
  HistogramBucket,
  HostDetail,
  ModbusHostActivity,
  ModbusConversation,
  Finding,
  NetworkInfo,
  Question,
  Role,
  RouteLink,
  ViewMode,
} from '@/types/network'
import type {
  CaptureOptions,
  CaptureStatus,
  InterfaceInfo,
  PacketDetail,
  PacketPage,
} from '@/types/capture'
import { useAppStore, type ImportStage } from '@/stores/app'
import { useTopologyStore } from '@/stores/topology'
import { useTimelineStore } from '@/stores/timeline'
import { describeSkipped } from '@/utils/skipped'

/** Resolution of the timeline's traffic sparkline. */
const HISTOGRAM_BUCKETS = 120

/** Turn backend errors into something a person can act on. */
export function humanizeError(raw: string): string {
  const msg = raw.toLowerCase()
  // The backend says what an unreadable file looks like and what it would
  // read instead; that sentence is the message.
  if (msg.startsWith('not understood: ')) return raw.slice('not understood: '.length)
  // The backend's link-type message is specific and actionable; keep it.
  if (msg.includes('link type')) return raw.replace(/^parse error: /i, '')
  if (msg.includes('file too small') || msg.includes('pcap reader') || msg.includes('pcapng')) {
    return 'This capture is cut short or damaged and could not be read.'
  }
  if (msg.startsWith('parse error: ')) {
    return `This file could not be read: ${raw.slice('parse error: '.length)}.`
  }
  if (msg.includes('io error') || msg.includes('no such file') || msg.includes('os error')) {
    return 'Couldn’t open that file. Check that it still exists and is readable.'
  }
  if (msg.includes('stop the live capture before answering')) {
    return 'Stop the live capture before answering.'
  }
  if (msg.includes('stop the live capture')) {
    return 'Stop the live capture before adding files to this network.'
  }
  return raw
}

/** Why a capture produced nothing, with the reasons the backend counted. */
function noTrafficMessage(result: ImportResult): string {
  const reasons = describeSkipped(result.skipped)
  const detail =
    reasons.length > 0
      ? ` (${result.frames_read.toLocaleString()} frames read: ${reasons.join(', ')})`
      : ''
  return (
    `No readable network traffic in this capture${detail}. purdungeon reads IPv4, IPv6 and ARP ` +
    'over Ethernet, VLAN-tagged, Linux cooked, raw-IP and loopback captures.'
  )
}

function plural(n: number, one: string, many = `${one}s`): string {
  return `${n.toLocaleString()} ${n === 1 ? one : many}`
}

/** Why a scan, table or inventory added no device. */
function noDevicesMessage(result: Imported): string {
  const { down, empty, unreadable } = result.source.skipped
  const reasons: string[] = []
  if (down > 0) reasons.push(`${plural(down, 'host')} did not answer`)
  if (empty > 0) reasons.push(`${plural(empty, 'record')} named no device`)
  if (unreadable > 0) reasons.push(`${plural(unreadable, 'record')} could not be read`)
  const detail = reasons.length > 0 ? `: ${reasons.join(', ')}` : ''
  return `No devices in this ${result.source.format_label}${detail}.`
}

/** What a file added, for its row: packets for a capture, devices and open
 *  ports for anything else. */
function describeOutcome(result: Imported): string {
  const source = result.source
  if (source.kind === 'capture') return plural(result.packet_count, 'packet')
  if (source.duplicate_of !== null) {
    const what = source.kind === 'scan' ? 'scan' : 'file'
    return `Same ${what} as ${source.duplicate_of}`
  }
  const parts = [plural(source.devices, 'device')]
  if (source.services > 0) parts.push(plural(source.services, 'open port'))
  if (source.replaced !== null) parts.push(`replaces ${source.replaced}`)
  return parts.join(' · ')
}

export function useTauri() {
  /** Open a file of any readable kind as a new session. */
  async function importFile(path: string): Promise<Imported> {
    return invoke<Imported>('import_file', { path })
  }

  /** Stitch a file of any readable kind into the loaded session. */
  async function addFile(path: string): Promise<Imported> {
    return invoke<Imported>('add_file', { path })
  }

  /** Have the backend work out what the dropped paths are: files by their
   *  content, folders by the network data inside them. */
  async function inspectPaths(paths: string[]): Promise<Inputs> {
    return invoke<Inputs>('inspect_paths', { paths })
  }

  async function getRouteLinks(): Promise<RouteLink[]> {
    return invoke<RouteLink[]>('get_route_links')
  }

  async function getQuestions(): Promise<Question[]> {
    return invoke<Question[]>('get_questions')
  }

  async function getHosts(): Promise<Host[]> {
    return invoke<Host[]>('get_hosts')
  }

  async function getConnections(): Promise<Connection[]> {
    return invoke<Connection[]>('get_connections')
  }

  async function getNetworks(): Promise<NetworkInfo[]> {
    return invoke<NetworkInfo[]>('get_networks')
  }

  async function getTimeRange(): Promise<[number, number]> {
    return invoke<[number, number]>('get_time_range')
  }

  async function getTrafficHistogram(buckets: number): Promise<HistogramBucket[]> {
    return invoke<HistogramBucket[]>('get_traffic_histogram', { buckets })
  }

  // Positions are kept per view: a spot arranged among the networks means
  // nothing among the Purdue levels.
  async function saveNodePosition(
    hostId: number,
    layout: ViewMode,
    x: number,
    y: number,
  ): Promise<void> {
    return invoke<void>('save_node_position', { hostId, layout, x, y })
  }

  async function getNodePositions(layout: ViewMode): Promise<[number, number, number][]> {
    return invoke<[number, number, number][]>('get_node_positions', { layout })
  }

  async function getHostDetail(hostId: number): Promise<HostDetail> {
    return invoke<HostDetail>('get_host_detail', { hostId })
  }

  async function getFindings(): Promise<Finding[]> {
    return invoke<Finding[]>('get_findings')
  }

  async function getModbusHostActivity(hostId: number): Promise<ModbusHostActivity> {
    return invoke<ModbusHostActivity>('get_modbus_host_activity', { hostId })
  }

  async function getModbusConversation(connectionId: number): Promise<ModbusConversation> {
    return invoke<ModbusConversation>('get_modbus_conversation', { connectionId })
  }

  async function setRoleOverride(hostId: number, role: Role | null): Promise<void> {
    return invoke<void>('set_role_override', { hostId, role })
  }

  async function setLevelOverride(hostId: number, level: number | null): Promise<void> {
    return invoke<void>('set_level_override', { hostId, level })
  }

  // ── Live capture ──────────────────────────────────────────────────────

  async function listInterfaces(): Promise<InterfaceInfo[]> {
    return invoke<InterfaceInfo[]>('list_interfaces')
  }

  async function startCapture(options: CaptureOptions): Promise<CaptureStatus> {
    return invoke<CaptureStatus>('start_capture', { options })
  }

  async function stopCapture(): Promise<CaptureStatus> {
    return invoke<CaptureStatus>('stop_capture')
  }

  async function captureStatus(): Promise<CaptureStatus | null> {
    return invoke<CaptureStatus | null>('capture_status')
  }

  async function getPackets(
    offset: number,
    limit: number,
    query: string | null,
  ): Promise<PacketPage> {
    return invoke<PacketPage>('get_packets', { offset, limit, query })
  }

  async function getPacketDetail(no: number): Promise<PacketDetail> {
    return invoke<PacketDetail>('get_packet_detail', { no })
  }

  /** Copy the capture's spool to `path`; resolves to the bytes written. */
  async function saveCapture(path: string): Promise<number> {
    return invoke<number>('save_capture', { path })
  }

  /** Stop any capture, remove its spool, and drop the session. */
  async function closeSession(): Promise<void> {
    return invoke<void>('close_session')
  }

  /**
   * Fold the session's latest state into the view in place: the once-a-second
   * refresh during a live capture. Nothing is rebuilt or re-fitted, a user's
   * time window survives, and the histogram (a scan of every packet) is only
   * fetched when asked.
   */
  async function refreshLive(withHistogram: boolean) {
    const appStore = useAppStore()
    const topologyStore = useTopologyStore()
    const timelineStore = useTimelineStore()
    const [hosts, connections, networks, timeRange, findings, histogram] = await Promise.all([
      getHosts(),
      getConnections(),
      getNetworks(),
      getTimeRange(),
      getFindings(),
      withHistogram ? getTrafficHistogram(HISTOGRAM_BUCKETS) : Promise.resolve(null),
    ])
    timelineStore.extendFullRange(timeRange[0], timeRange[1])
    if (histogram) timelineStore.histogram = histogram
    if (topologyStore.nodes.length === 0) {
      // The first devices of a fresh live session: lay them out and fit
      // the view once, as a file import would.
      topologyStore.buildGraph(hosts, connections, networks)
    } else {
      topologyStore.mergeGraph(hosts, connections, networks)
    }
    topologyStore.findings = findings
    appStore.liveTick += 1
  }

  /** Fetch the (possibly merged) session and rebuild the topology from it. */
  async function refreshView(reset: boolean) {
    const topologyStore = useTopologyStore()
    const timelineStore = useTimelineStore()
    const layout = topologyStore.viewMode
    const [hosts, connections, networks, timeRange, findings, saved, histogram, routes, questions] =
      await Promise.all([
        getHosts(),
        getConnections(),
        getNetworks(),
        getTimeRange(),
        getFindings(),
        getNodePositions(layout),
        getTrafficHistogram(HISTOGRAM_BUCKETS),
        getRouteLinks(),
        getQuestions(),
      ])
    // The user may have switched views while the session loaded, and the
    // positions fetched belong to the view that was showing when it began.
    const positions =
      topologyStore.viewMode === layout ? saved : await getNodePositions(topologyStore.viewMode)
    if (reset) {
      // Clear selection, filters, and findings left over from a previous session
      topologyStore.reset()
    }
    timelineStore.setFullRange(timeRange[0], timeRange[1])
    timelineStore.histogram = histogram
    topologyStore.buildGraph(hosts, connections, networks, positions, routes)
    topologyStore.findings = findings
    topologyStore.questions = questions
  }

  /**
   * Apply the user's answer to a question. An answer can merge or split
   * devices or take a file out, so the whole view is rebuilt from the
   * session; positions the user arranged are kept.
   */
  async function answerQuestion(key: string, choice: string) {
    await invoke<void>('answer_question', { key, choice })
    const topologyStore = useTopologyStore()
    // A device the answer merged away or split off may be the one selected.
    topologyStore.clearSelection()
    await refreshView(false)
  }

  /** One worker drains the import queue; a drop during a batch only adds to it. */
  let workerRunning = false

  async function runQueue() {
    const appStore = useAppStore()
    if (workerRunning) return
    workerRunning = true
    const startedFresh = appStore.sessionName === null
    appStore.freshBatch = startedFresh

    // The backend's events name no file; the worker never overlaps imports,
    // so whatever is running is the target.
    let running: number | null = null
    const unlistenProgress = await listen<{ bytes_done: number; bytes_total: number }>(
      'import-progress',
      (event) => {
        if (running !== null && event.payload.bytes_total > 0) {
          appStore.setJobProgress(running, event.payload.bytes_done / event.payload.bytes_total)
        }
      },
    )
    const unlistenStage = await listen<ImportStage>('import-stage', (event) => {
      if (running !== null) appStore.setJobStage(running, event.payload)
    })

    // The last file that loaded keeps its row "running" until the view is
    // built, so the final stage reads honestly.
    let pending: { id: number; outcome: string; notes: string[] } | null = null
    let loadedAny = false
    try {
      for (;;) {
        const job = appStore.jobs.find((j) => j.status === 'queued')
        if (!job) break
        if (pending) {
          appStore.finishJob(pending.id, pending.outcome, pending.notes)
          pending = null
        }
        running = job.id
        appStore.startJob(job.id)
        // The first file into an empty session opens it; everything after
        // stitches in. Decided per job, so a failed first file is not fatal.
        const mode = appStore.sessionName === null ? 'replace' : 'append'
        try {
          const result = mode === 'append' ? await addFile(job.path) : await importFile(job.path)
          const source = result.source
          const outcome = describeOutcome(result)
          if (source.kind === 'capture' && result.packet_count === 0 && mode === 'replace') {
            appStore.failJob(job.id, noTrafficMessage(result))
          } else if (source.kind !== 'capture' && source.id === null) {
            // Nothing was added: a duplicate of a file already loaded is
            // worth a calm note, a file with no devices in it an explanation.
            if (source.duplicate_of !== null) appStore.finishJob(job.id, outcome, source.notes)
            else appStore.failJob(job.id, noDevicesMessage(result))
          } else {
            if (mode === 'replace') {
              appStore.setLoadedFile(job.path, source.format_label, outcome, result)
            } else {
              appStore.addSource(job.path, source.format_label, outcome, result)
            }
            pending = { id: job.id, outcome, notes: source.notes }
            loadedAny = true
          }
        } catch (e) {
          appStore.failJob(job.id, humanizeError(e instanceof Error ? e.message : String(e)))
        }
        running = null
      }
      if (pending) appStore.setJobStage(pending.id, 'building-view')
      if (loadedAny) await refreshView(startedFresh)
      if (pending) appStore.finishJob(pending.id, pending.outcome, pending.notes)
    } finally {
      unlistenProgress()
      unlistenStage()
      appStore.freshBatch = false
      // The overlay covered a fresh batch from start to finish, so its finished
      // rows need no card afterwards, unless one failed or has something to
      // say about its file: those are handed to the card to be read.
      const toRead = appStore.jobs.some((j) => j.status === 'failed' || j.notes.length > 0)
      if (startedFresh && !toRead) appStore.clearFinishedJobs()
      workerRunning = false
    }
  }

  /**
   * Queue whatever the user handed over: captures, scan results, device
   * tables, or folders of them, in any mix. The backend identifies each file
   * by its content. On an empty window the first one opens the session; over
   * a loaded view they stitch in; during a running batch they join the
   * queue. The view is rebuilt once when the queue drains.
   */
  async function loadFiles(paths: string[]) {
    const appStore = useAppStore()
    let inputs: Inputs
    try {
      inputs = await inspectPaths(paths)
    } catch (e) {
      appStore.setError(humanizeError(e instanceof Error ? e.message : String(e)))
      return
    }
    if (inputs.files.length === 0) {
      appStore.setError(
        inputs.ignored > 0
          ? `None of the ${plural(inputs.ignored, 'file')} in there is network data. ` +
              'purdungeon reads captures, nmap, Nessus and masscan output, ARP tables and ' +
              'CSV inventories.'
          : 'Nothing to read there.',
      )
      return
    }
    appStore.enqueue(inputs.files)
    await runQueue()
  }

  /** Extensions the picker shows by default. Detection reads content, so
   *  "All files" is always offered beside them. */
  let knownExtensions: string[] | null = null

  /** Open the native file picker and load whatever the user selects. */
  async function pickAndLoadFiles() {
    knownExtensions ??= await invoke<string[]>('known_extensions')
    const selected = await open({
      multiple: true,
      filters: [
        { name: 'Captures, scan results and device tables', extensions: knownExtensions },
        { name: 'All files', extensions: ['*'] },
      ],
    })
    if (!selected) return
    await loadFiles(Array.isArray(selected) ? selected : [selected])
  }

  /** Captures named on the command line, or handed over by the OS before the
   *  window was listening. Drained on the first call. */
  async function initialCaptures(): Promise<string[]> {
    return invoke<string[]>('initial_captures')
  }

  /** The sample captures bundled into the binary (see examples/): three public
   *  ICS lab traces, loaded as one stitched session. */
  async function loadSampleCaptures() {
    await loadFiles(await invoke<string[]>('sample_captures'))
  }

  return {
    importFile,
    addFile,
    getRouteLinks,
    getQuestions,
    answerQuestion,
    getHosts,
    getConnections,
    getNetworks,
    getTimeRange,
    getTrafficHistogram,
    saveNodePosition,
    getNodePositions,
    getHostDetail,
    getFindings,
    getModbusHostActivity,
    getModbusConversation,
    setRoleOverride,
    setLevelOverride,
    loadFiles,
    pickAndLoadFiles,
    initialCaptures,
    loadSampleCaptures,
    listInterfaces,
    startCapture,
    stopCapture,
    captureStatus,
    getPackets,
    getPacketDetail,
    saveCapture,
    closeSession,
    refreshLive,
  }
}
