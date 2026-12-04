import { invoke } from '@tauri-apps/api/core'
import { listen } from '@tauri-apps/api/event'
import { open, save } from '@tauri-apps/plugin-dialog'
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
  FindingDetail,
  NetworkInfo,
  Display,
  Mark,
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
import type {
  Highlight,
  HighlightDraft,
  ProjectInfo,
  RecentProject,
  Settings,
  SourceInfo,
} from '@/types/project'
import { PROJECT_EXTENSION } from '@/types/project'
import { useAppStore, type ImportStage } from '@/stores/app'
import { useTopologyStore } from '@/stores/topology'
import { useTimelineStore } from '@/stores/timeline'
import { useCaptureStore } from '@/stores/capture'
import { useHighlightsStore } from '@/stores/highlights'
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
  // Sentences the backend wrote for the user already.
  if (msg.startsWith('stop the live capture before ') && raw.endsWith('.')) return raw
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

  /** Where several devices sit in one view, stored in one go: what the
   *  network view writes once its layout has come to rest. */
  async function saveNodePositions(
    layout: ViewMode,
    positions: [number, number, number][],
  ): Promise<void> {
    return invoke<void>('save_node_positions', { layout, positions })
  }

  /** Where the user put each bubble of the network view, by its key
   *  (`net:10.0.1.0/24`, `external`, `no-address`). */
  async function getBubblePositions(): Promise<[string, number, number][]> {
    return invoke<[string, number, number][]>('get_bubble_positions')
  }

  async function saveBubblePositions(positions: [string, number, number][]): Promise<void> {
    return invoke<void>('save_bubble_positions', { positions })
  }

  async function getNodePositions(layout: ViewMode): Promise<[number, number, number][]> {
    return invoke<[number, number, number][]>('get_node_positions', { layout })
  }

  async function getHostDetail(hostId: number): Promise<HostDetail> {
    return invoke<HostDetail>('get_host_detail', { hostId })
  }

  /** Everything one finding of a vulnerability scan says: the texts a
   *  device's list of findings leaves out, fetched when one is opened. */
  async function getFindingDetail(id: number): Promise<FindingDetail> {
    return invoke<FindingDetail>('get_finding_detail', { id })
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

  // ── Projects ──────────────────────────────────────────────────────────
  //
  // Every session is a project: one file that holds the network, the list
  // of files it came from, and what the user decided. The backend writes it
  // a moment after every change, so nothing here saves.

  async function getSources(): Promise<SourceInfo[]> {
    return invoke<SourceInfo[]>('get_sources')
  }

  /** Ask the backend what is open and what is in it. */
  async function refreshProject() {
    const appStore = useAppStore()
    const info = await invoke<ProjectInfo | null>('get_project')
    appStore.setProject(info, info ? await getSources() : [])
  }

  /** A project just became the open one: the canvas takes the view and the
   *  toggles it was left with. Set before the graph is built. */
  function adoptSettings(settings: Settings) {
    const topologyStore = useTopologyStore()
    topologyStore.viewMode = settings.view
    topologyStore.showRoutes = settings.show_routes
    topologyStore.collapseExternal = settings.collapse_external
  }

  /** Show a project the backend has just opened, in place of whatever the
   *  window showed before. */
  async function showProject(info: ProjectInfo) {
    const appStore = useAppStore()
    useTopologyStore().reset()
    useTimelineStore().reset()
    useCaptureStore().reset()
    useHighlightsStore().reset()
    appStore.reset()
    adoptSettings(info.settings)
    appStore.setProject(info, await getSources())
    await refreshView(true)
  }

  async function openProject(path: string) {
    // Where things were last dragged belongs to the project being left.
    await useTopologyStore().flushLayout()
    await showProject(await invoke<ProjectInfo>('open_project', { path }))
  }

  const projectFilter = { name: 'purdungeon project', extensions: [PROJECT_EXTENSION] }

  /** Pick a project file and open it. Resolves to an error message when
   *  the file could not be opened, for the caller to show. */
  async function pickAndOpenProject(): Promise<string | null> {
    const selected = await open({ multiple: false, filters: [projectFilter] })
    if (!selected || Array.isArray(selected)) return null
    return tryProject(() => openProject(selected))
  }

  /** Pick a place and start an empty project there. */
  async function pickAndCreateProject(): Promise<string | null> {
    const path = await save({ title: 'New project', filters: [projectFilter] })
    if (!path) return null
    return tryProject(async () => {
      await useTopologyStore().flushLayout()
      await showProject(await invoke<ProjectInfo>('new_project', { path }))
    })
  }

  /** Give the open session a place. One that already has a place is copied
   *  there, and the copy is the one that stays open. */
  async function pickAndSaveProjectAs(): Promise<string | null> {
    const appStore = useAppStore()
    const current = appStore.project
    if (!current) return null
    const path = await save({
      title: current.unsaved ? 'Save as project' : 'Save a copy',
      defaultPath: current.unsaved ? undefined : `${current.name} copy.${PROJECT_EXTENSION}`,
      filters: [projectFilter],
    })
    if (!path) return null
    return tryProject(async () => {
      appStore.project = await invoke<ProjectInfo>('save_project_as', { path })
      appStore.noteSaved(true, null)
    })
  }

  /** Run a project action; resolve to what went wrong, in words, or null. */
  async function tryProject(action: () => Promise<void>): Promise<string | null> {
    try {
      await action()
      return null
    } catch (e) {
      return humanizeError(e instanceof Error ? e.message : String(e))
    }
  }

  /** Store the project's settings. Declared networks regroup the devices,
   *  so the view is rebuilt when they changed. */
  async function updateSettings(settings: Settings) {
    const appStore = useAppStore()
    const before = JSON.stringify(appStore.project?.settings.networks ?? [])
    const info = await invoke<ProjectInfo>('update_settings', { settings })
    appStore.project = info
    if (JSON.stringify(info.settings.networks) !== before) await refreshView(false)
  }

  async function recentProjects(): Promise<RecentProject[]> {
    return invoke<RecentProject[]>('recent_projects')
  }

  /** Take a project off the start screen's list. A session that was never
   *  saved is deleted with it; a saved project's file is left alone. */
  async function forgetProject(path: string): Promise<void> {
    return invoke<void>('forget_project', { path })
  }

  /** Take a file out of the project with everything only it contributed. */
  async function removeSource(id: number) {
    await invoke<void>('remove_source', { id })
    // A device only that file knew may be the one selected.
    useTopologyStore().clearSelection()
    await Promise.all([refreshView(false), refreshProject()])
  }

  /**
   * Fetch devices, conversations and networks again and fold them into the
   * view in place: nothing is laid out anew or re-fitted. For changes to how
   * things are drawn (a device greyed, a file hidden), not to what exists.
   */
  async function refreshGraph() {
    await refreshLive(false)
  }

  /** Grey out or hide devices, or with `null` show them as usual again. */
  async function setHostMark(hostIds: number[], mark: Mark | null) {
    await invoke<void>('set_host_mark', { hostIds, mark })
    await refreshGraph()
  }

  /** Show, grey out or hide a file on the canvas, with what only it knows.
   *  The file stays in the project either way. */
  async function setSourceDisplay(id: number, display: Display) {
    await invoke<void>('set_source_display', { id, display })
    await Promise.all([refreshGraph(), refreshProject()])
  }

  /** Give a file a name of the user's own; `null` goes back to its own. */
  async function renameSource(id: number, name: string | null) {
    await invoke<void>('rename_source', { id, name })
    await refreshProject()
  }

  // Saved highlights. The highlights store is the one caller: it keeps the
  // list and which one is showing.
  async function getHighlights(): Promise<Highlight[]> {
    return invoke<Highlight[]>('get_highlights')
  }

  /** Create a highlight (no id) or replace one whole (with its id). */
  async function saveHighlight(highlight: HighlightDraft): Promise<Highlight> {
    return invoke<Highlight>('save_highlight', { highlight })
  }

  async function deleteHighlight(id: number): Promise<void> {
    return invoke<void>('delete_highlight', { id })
  }

  async function reorderHighlights(ids: number[]): Promise<void> {
    return invoke<void>('reorder_highlights', { ids })
  }

  /** Put the project's files in the order given. */
  async function reorderSources(ids: number[]) {
    const appStore = useAppStore()
    // The list follows the hand at once; the backend's answer confirms it.
    const byId = new Map(appStore.files.map((file) => [file.id, file]))
    const ordered = ids.flatMap((id) => byId.get(id) ?? [])
    appStore.files = [...ordered, ...appStore.files.filter((file) => !ids.includes(file.id))]
    await invoke<void>('reorder_sources', { ids })
    appStore.files = await getSources()
  }

  /**
   * Close the project: the backend stops any capture, writes what changed
   * and drops the session; the stores forget the view. Resolves to an error
   * message when the last changes could not be written, in which case the
   * project stays open unless `discard` lets them go.
   */
  async function closeProject(discard = false): Promise<string | null> {
    try {
      // The last drag is written before the project is, not lost with it.
      await useTopologyStore().flushLayout()
      await invoke<void>('close_session', { discard })
    } catch (e) {
      return humanizeError(e instanceof Error ? e.message : String(e))
    }
    useTopologyStore().reset()
    useTimelineStore().reset()
    useCaptureStore().reset()
    useHighlightsStore().reset()
    useAppStore().reset()
    return null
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
    const [hosts, connections, networks, routes, timeRange, findings, questions, histogram] =
      await Promise.all([
        getHosts(),
        getConnections(),
        getNetworks(),
        getRouteLinks(),
        getTimeRange(),
        getFindings(),
        getQuestions(),
        withHistogram ? getTrafficHistogram(HISTOGRAM_BUCKETS) : Promise.resolve(null),
      ])
    timelineStore.extendFullRange(timeRange[0], timeRange[1])
    if (histogram) timelineStore.histogram = histogram
    // The store folds it in where it changed anything, and lays the first
    // devices of an empty canvas out and fits the view once. Routes come
    // along because hiding a file hides the routes only it traced.
    topologyStore.mergeGraph(hosts, connections, networks, routes)
    topologyStore.findings = findings
    // Live traffic can raise a question or settle one.
    topologyStore.questions = questions
    appStore.liveTick += 1
  }

  /**
   * Fetch the (possibly merged) session and show it. A network view that is
   * open takes it in place: what is new appears among what is there, and
   * pan, zoom and the arrangement stay as they are. A session just opened,
   * and the Purdue view, are laid out from the saved positions and fitted.
   */
  async function refreshView(reset: boolean) {
    const topologyStore = useTopologyStore()
    const timelineStore = useTimelineStore()
    // Where things were left, for the view given: the bubbles have places
    // of their own in the network view.
    const savedFor = (view: ViewMode) =>
      Promise.all([
        getNodePositions(view),
        view === 'network' ? getBubblePositions() : Promise.resolve([]),
      ])
    const layout = topologyStore.viewMode
    const [hosts, connections, networks, timeRange, findings, saved, histogram, routes, questions] =
      await Promise.all([
        getHosts(),
        getConnections(),
        getNetworks(),
        getTimeRange(),
        getFindings(),
        savedFor(layout),
        getTrafficHistogram(HISTOGRAM_BUCKETS),
        getRouteLinks(),
        getQuestions(),
      ])
    if (reset) {
      // Clear selection, filters, and findings left over from a previous session
      topologyStore.reset()
    }
    timelineStore.histogram = histogram
    if (!reset && topologyStore.viewMode === 'network' && topologyStore.nodes.length > 0) {
      timelineStore.extendFullRange(timeRange[0], timeRange[1])
      topologyStore.mergeGraph(hosts, connections, networks, routes)
    } else {
      // The user may have switched views while the session loaded, and the
      // positions fetched belong to the view that was showing when it began.
      const [positions, bubblePositions] =
        topologyStore.viewMode === layout ? saved : await savedFor(topologyStore.viewMode)
      timelineStore.setFullRange(timeRange[0], timeRange[1])
      topologyStore.buildGraph(hosts, connections, networks, positions, routes, bubblePositions)
    }
    topologyStore.findings = findings
    topologyStore.questions = questions
    // A file added or taken out can change which devices a highlight still has.
    await useHighlightsStore().load()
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
    // "Leave it out" takes a file out of the project, so the list follows.
    await Promise.all([refreshView(false), refreshProject()])
  }

  /** One worker drains the import queue; a drop during a batch only adds to it. */
  let workerRunning = false

  async function runQueue() {
    const appStore = useAppStore()
    if (workerRunning) return
    workerRunning = true
    // An empty window and an empty project both get the full-screen
    // sequence: there is no view yet for a card to sit over.
    const startedFresh = !appStore.hasProject || appStore.files.length === 0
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
        const mode = appStore.hasProject ? 'append' : 'replace'
        try {
          const result = mode === 'append' ? await addFile(job.path) : await importFile(job.path)
          const source = result.source
          const outcome = describeOutcome(result)
          if (source.kind === 'capture' && result.packet_count === 0 && mode === 'replace') {
            // The backend opened a session for it, with nothing in it.
            await invoke<void>('close_session', { discard: true })
            appStore.failJob(job.id, noTrafficMessage(result))
          } else if (source.kind !== 'capture' && source.id === null) {
            // Nothing was added: a duplicate of a file already loaded is
            // worth a calm note, a file with no devices in it an explanation.
            if (source.duplicate_of !== null) appStore.finishJob(job.id, outcome, source.notes)
            else appStore.failJob(job.id, noDevicesMessage(result))
          } else {
            // The file is in the project now: the list shows it at once,
            // and the next file in the batch is added rather than opened.
            await refreshProject()
            if (mode === 'replace' && appStore.project) adoptSettings(appStore.project.settings)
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
    // A project among them is opened, and the rest is added to it: "this
    // project, plus these new scans" is one drop.
    const projects = inputs.files.filter((file) => file.kind === 'project')
    const rest = inputs.files.filter((file) => file.kind !== 'project')
    if (projects.length > 0) {
      const [project, ...others] = projects
      const problem =
        project.problem ??
        (workerRunning
          ? 'Wait for the files being added before opening another project.'
          : await tryProject(() => openProject(project.path)))
      if (problem !== null) {
        // Nothing was opened, so the other files have nowhere to go.
        appStore.enqueue([{ ...project, problem }])
        return
      }
      appStore.enqueue(
        others.map((file) => ({ ...file, problem: 'Only one project can be open at a time.' })),
      )
    }
    if (rest.length === 0) return
    appStore.enqueue(rest)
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
        {
          name: 'Captures, scan results, device tables and projects',
          extensions: [...knownExtensions, PROJECT_EXTENSION],
        },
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
    getFindingDetail,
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
    refreshLive,
    refreshGraph,
    saveNodePositions,
    getBubblePositions,
    saveBubblePositions,
    setHostMark,
    setSourceDisplay,
    renameSource,
    getHighlights,
    saveHighlight,
    deleteHighlight,
    reorderHighlights,
    refreshView,
    refreshProject,
    adoptSettings,
    openProject,
    pickAndOpenProject,
    pickAndCreateProject,
    pickAndSaveProjectAs,
    updateSettings,
    recentProjects,
    forgetProject,
    removeSource,
    reorderSources,
    closeProject,
  }
}
