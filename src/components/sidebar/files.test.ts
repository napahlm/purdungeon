import { describe, expect, it } from 'vitest'
import {
  arrangeFiles,
  directionLabel,
  fileFacts,
  fileOrigin,
  isLiveRun,
  orderToKeep,
  sortFiles,
  splitName,
  startsDescending,
  type SortKey,
} from './files'
import { liveRun, source } from './fixtures'

const ids = (files: { id: number }[]) => files.map((file) => file.id)

describe('sorting the files', () => {
  // In the user's order: 1, 2, 3, 4.
  const files = [
    source(1, { label: 'delta.pcap', started: 300, size: 50, added: 40 }),
    source(2, {
      label: 'alpha.xml',
      kind: 'scan',
      format_label: 'nmap scan',
      started: 100,
      size: 900,
      added: 10,
      devices: 7,
      frames: null,
    }),
    source(3, { label: 'zulu.pcap', name: 'Bravo site', started: null, size: null, added: 30 }),
    source(4, {
      label: 'charlie.pcapng',
      format_label: 'pcapng capture',
      started: 200,
      size: 400,
      added: 20,
      frames: { ...source(4).frames!, packet_count: 5 },
    }),
  ]

  it('leaves the user’s own order alone', () => {
    expect(sortFiles(files, { key: 'order', descending: false })).toBe(files)
    expect(sortFiles(files, { key: 'order', descending: true })).toBe(files)
  })

  it('sorts by the name a file goes by, the user’s before its own', () => {
    // alpha.xml, Bravo site (zulu.pcap renamed), charlie.pcapng, delta.pcap
    expect(ids(sortFiles(files, { key: 'name', descending: false }))).toEqual([2, 3, 4, 1])
    expect(ids(sortFiles(files, { key: 'name', descending: true }))).toEqual([1, 4, 3, 2])
  })

  it('sorts by what a file is', () => {
    // nmap scan, pcap capture (1 then 3, in the user's order), pcapng capture
    expect(ids(sortFiles(files, { key: 'type', descending: false }))).toEqual([2, 1, 3, 4])
  })

  it('sorts by when a file was taken, one that does not say first', () => {
    expect(ids(sortFiles(files, { key: 'taken', descending: false }))).toEqual([3, 2, 4, 1])
    expect(ids(sortFiles(files, { key: 'taken', descending: true }))).toEqual([1, 4, 2, 3])
  })

  it('sorts by how much a file holds: packets for a capture, devices otherwise', () => {
    // 100 packets (1), 7 devices (2), 100 packets (3), 5 packets (4)
    expect(ids(sortFiles(files, { key: 'contains', descending: true }))).toEqual([1, 3, 2, 4])
  })

  it('sorts by size, a live run with none as the smallest', () => {
    expect(ids(sortFiles(files, { key: 'size', descending: false }))).toEqual([3, 1, 4, 2])
  })

  it('sorts by when a file was added', () => {
    expect(ids(sortFiles(files, { key: 'added', descending: true }))).toEqual([1, 3, 4, 2])
  })

  it('keeps files that compare equal in the user’s order, and never reorders the list it was given', () => {
    const same = [source(3), source(1), source(2)].map((file) => ({ ...file, size: 10 }))
    expect(ids(sortFiles(same, { key: 'size', descending: true }))).toEqual([3, 1, 2])
    sortFiles(files, { key: 'name', descending: false })
    expect(ids(files)).toEqual([1, 2, 3, 4])
  })

  it('says which end comes first in the words of what is sorted', () => {
    expect(directionLabel({ key: 'name', descending: false })).toBe('A to Z')
    expect(directionLabel({ key: 'type', descending: true })).toBe('Z to A')
    expect(directionLabel({ key: 'taken', descending: true })).toBe('Latest first')
    expect(directionLabel({ key: 'added', descending: false })).toBe('Earliest first')
    expect(directionLabel({ key: 'size', descending: true })).toBe('Largest first')
    expect(directionLabel({ key: 'contains', descending: false })).toBe('Smallest first')
  })

  it('starts text from A and amounts and dates from the largest and latest', () => {
    const descending = (['name', 'type', 'taken', 'contains', 'size', 'added'] as SortKey[]).filter(
      startsDescending,
    )
    expect(descending).toEqual(['taken', 'contains', 'size', 'added'])
  })
})

describe('the capture in progress', () => {
  const files = [source(1, { label: 'b.pcap' }), source(2, { label: 'a.pcap' }), liveRun(3)]

  it('is a live run without counts, while an interface is listened on', () => {
    expect(isLiveRun(liveRun(3), true)).toBe(true)
    // Nothing is being captured: the row is a run that never got its counts.
    expect(isLiveRun(liveRun(3), false)).toBe(false)
    // A run that finished earlier, while another one is going.
    expect(isLiveRun(liveRun(3, { frames: source(3).frames }), true)).toBe(false)
    expect(isLiveRun(source(1), true)).toBe(false)
  })

  it('stays at the top whatever the sort', () => {
    const sorts: SortKey[] = ['order', 'name', 'type', 'taken', 'contains', 'size', 'added']
    for (const key of sorts) {
      for (const descending of [false, true]) {
        expect(arrangeFiles(files, { key, descending }, true)[0].id).toBe(3)
      }
    }
    expect(ids(arrangeFiles(files, { key: 'name', descending: false }, true))).toEqual([3, 2, 1])
  })

  it('takes its place among the others once the capture has stopped', () => {
    expect(ids(arrangeFiles(files, { key: 'order', descending: false }, false))).toEqual([1, 2, 3])
  })

  it('keeps its place in the user’s order when the rows around it are rearranged', () => {
    // On screen: live (3), then 1 and 2. The user swaps 1 and 2.
    expect(orderToKeep(files, [3, 2, 1], true)).toEqual([2, 1, 3])
    // Without a capture the order on screen is the order to keep.
    expect(orderToKeep(files, [3, 2, 1], false)).toEqual([3, 2, 1])
  })

  it('stores every file, also one that arrived while the rows were being moved', () => {
    const grown = [...files, source(4)]
    expect(orderToKeep(grown, [3, 2, 1], true)).toEqual([2, 1, 3, 4])
    // And never one that has gone meanwhile.
    expect(orderToKeep([files[0], files[2]], [3, 2, 1], true)).toEqual([1, 3])
  })
})

describe('what a row says', () => {
  it('cuts a long name in the middle, so its end and extension always show', () => {
    expect(splitName('plant.pcap')).toEqual(['plant.pcap', ''])
    const long = 'plant-a-floor-2-switch-cabinet-capture-2026-12-03.pcapng'
    const [head, tail] = splitName(long)
    expect(head + tail).toBe(long)
    expect(tail).toBe('12-03.pcapng')
  })

  it('counts packets for a capture and devices and open ports for a scan', () => {
    const [what, holds] = fileFacts(source(1, { size: 2048 }), null)
    expect(what[0].text).toBe('pcap capture')
    expect(holds.map((fact) => fact.text)).toEqual(['100 packets', '2.0 KB'])

    const scan = source(2, { kind: 'scan', format_label: 'nmap scan', devices: 1, services: 31 })
    const [, found] = fileFacts({ ...scan, frames: null }, null)
    expect(found.map((fact) => fact.text)).toEqual(['1 device', '31 open ports', '2.0 KB'])
  })

  it('marks a date the file does not vouch for, and says why', () => {
    const [[, taken]] = fileFacts(source(1, { time_known: false }), null)
    expect(taken.faint).toBe(true)
    expect(taken.title).toMatch(/does not say when it was taken/)
    const [[, known]] = fileFacts(source(1), null)
    expect(known.faint).toBeUndefined()
    // A file with no date at all says nothing about one.
    expect(fileFacts(source(1, { started: null }), null)[0]).toHaveLength(1)
  })

  it('counts the packets of the capture in progress from the running total', () => {
    const [what, holds] = fileFacts(liveRun(3), 1234)
    expect(what[0].text).toBe('live capture')
    // A live run has no file, so no size.
    expect(holds.map((fact) => fact.text)).toEqual([(1234).toLocaleString() + ' packets'])
  })

  it('names where a file came from, and its own name once the user gave it another', () => {
    const plain = fileOrigin(source(1, { label: 'plant.pcap' }))
    expect(plain.split('\n')[0]).toBe('plant.pcap')
    expect(plain).toContain('From: /captures/plant.pcap')
    expect(plain).not.toContain('File:')

    const renamed = fileOrigin(source(1, { label: 'plant.pcap', name: 'Plant A, night shift' }))
    expect(renamed.split('\n')[0]).toBe('Plant A, night shift')
    expect(renamed).toContain('File: plant.pcap')
    expect(renamed).toContain('From: /captures/plant.pcap')

    expect(fileOrigin(liveRun(3))).toContain('Captured live on en0')
  })
})
