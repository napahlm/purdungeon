import { beforeAll, describe, expect, it } from 'vitest'
import Konva from 'konva'
import type { CanvasNode } from '@/types/canvas'
import type { Host } from '@/types/network'
import { UI } from '@/ui/tokens'
import { host } from '@/components/sidebar/fixtures'
import {
  GREYED_OPACITY,
  NODE_RADIUS,
  createNodeGroup,
  scanSummary,
  updateNodeGroup,
} from './CanvasNode'

// Nothing is drawn here: what is tested is the scene Konva is told to hold.
// So it gets a drawing context that accepts every call and measures text by
// its length.
beforeAll(() => {
  HTMLCanvasElement.prototype.getContext = function (this: HTMLCanvasElement) {
    const context: Record<string, unknown> = {
      canvas: this,
      measureText: (text: string) => ({ width: text.length * 6 }),
      getImageData: () => ({ data: new Uint8ClampedArray(4) }),
      getLineDash: () => [],
    }
    return new Proxy(context, {
      get: (target, name: string) => target[name] ?? (() => {}),
    })
  } as unknown as HTMLCanvasElement['getContext']
  // The tokens come from the stylesheet in the app; here, names will do.
  for (const key of Object.keys(UI) as (keyof typeof UI)[]) UI[key] = `token-${key}`
})

function node(over: Partial<Host> = {}): CanvasNode {
  return {
    host: host(1, over),
    x: 0,
    y: 0,
    bandKey: 'net:10.0.1.0/24',
    color: 'node-colour',
    label: '10.0.1.1',
    sublabel: 'plc-pump1',
    shape: 'circle',
    dashed: false,
    hollow: false,
    dimmed: false,
    ties: null,
  }
}

const callbacks = {
  onDragMove: (_id: number, x: number, y: number) => ({ x, y }),
  onDragEnd: () => {},
  onClick: () => {},
}

const finding = (group: Konva.Group) => group.findOne('.node-finding') as Konva.Circle | undefined
const label = (group: Konva.Group) => group.findOne('.node-label') as Konva.Group
const ports = (group: Konva.Group) => group.findOne('.node-ports') as Konva.Group | undefined
const portsText = (group: Konva.Group) => (ports(group)!.findOne('Text') as Konva.Text).text()

/** Where everything in a label sits, the plate of open ports left out. */
function labelLayout(group: Konva.Group): string {
  return label(group)
    .getChildren((child) => child.name() !== 'node-ports')
    .map((child) => `${child.getClassName()} ${child.x()},${child.y()} ${child.width()}`)
    .join(' | ')
}

describe('what a scan found, marked on a device', () => {
  it('marks nothing on a device no scan has anything on', () => {
    const group = createNodeGroup(node(), callbacks)
    expect(finding(group)).toBeUndefined()
    expect(ports(group)).toBeUndefined()
    expect(scanSummary(node())).toBe('')
  })

  it('counts the open ports on a quiet plate that cannot be taken for a finding', () => {
    const group = createNodeGroup(node({ open_ports: 7 }), callbacks)
    expect(portsText(group)).toBe('7')
    const colours = ports(group)!
      .getChildren()
      .flatMap((shape) => [shape.attrs.fill as unknown, shape.attrs.stroke as unknown])
    expect(colours).not.toContain(UI.alert)
    expect(colours).not.toContain(UI.warn)
    expect(colours).not.toContain(UI.accent)
    // Ports alone are no finding.
    expect(finding(group)).toBeUndefined()
    // A server with hundreds open still gets a plate of a size.
    expect(portsText(createNodeGroup(node({ open_ports: 412 }), callbacks))).toBe('99+')
  })

  it('leaves the label as it was, and comes and goes with it', () => {
    const plain = createNodeGroup(node(), callbacks)
    const marked = createNodeGroup(node({ open_ports: 7, findings_critical: 2 }), callbacks)
    expect(labelLayout(marked)).toBe(labelLayout(plain))
    // The plate sits beside the shape, above the label's own plate.
    const plate = ports(marked)!
    const bottom = label(marked).y() + plate.y() + 10
    expect(bottom).toBeLessThan(label(marked).y())
    expect(label(marked).y() + plate.y()).toBeGreaterThan(0)
    // It is part of the label, so zooming out to where labels are switched
    // off switches it off with them.
    expect(plate.getParent()).toBe(label(marked))
    label(marked).visible(false)
    expect(plate.isVisible()).toBe(false)
    // The mark of a finding is not: it shows at any zoom.
    expect(finding(marked)!.getParent()).toBe(marked)
    expect(finding(marked)!.isVisible()).toBe(true)
  })

  it('marks critical findings in the alert colour and high ones in the warning colour', () => {
    const critical = createNodeGroup(node({ findings_critical: 1, findings_high: 4 }), callbacks)
    expect(finding(critical)!.fill()).toBe(UI.alert)
    const high = createNodeGroup(node({ findings_high: 4 }), callbacks)
    expect(finding(high)!.fill()).toBe(UI.warn)
    // On the shoulder of the shape, inside its selection ring.
    const mark = finding(high)!
    expect(Math.hypot(mark.x(), mark.y())).toBeLessThan(NODE_RADIUS + 6)
    expect(mark.y()).toBeLessThan(0)
    expect(mark.listening()).toBe(false)
  })

  it('follows the device when what scans know of it changes', () => {
    const device = node({ open_ports: 2 })
    const group = createNodeGroup(device, callbacks)
    expect(finding(group)).toBeUndefined()

    // A report was added: the store hands the same node a newer host.
    device.host = host(1, { open_ports: 5, findings_high: 1 })
    updateNodeGroup(group, device, false)
    expect(portsText(group)).toBe('5')
    expect(finding(group)!.fill()).toBe(UI.warn)
    const before = finding(group)
    // Nothing new: nothing is rebuilt.
    updateNodeGroup(group, device, true, 'match')
    expect(finding(group)).toBe(before)

    device.host = host(1, { open_ports: 5, findings_critical: 1, findings_high: 1 })
    updateNodeGroup(group, device, false)
    expect(finding(group)!.fill()).toBe(UI.alert)
    expect(group.find('.node-finding').length).toBe(1)

    // The files were taken out, or hidden.
    device.host = host(1)
    updateNodeGroup(group, device, false)
    expect(finding(group)).toBeUndefined()
    expect(ports(group)).toBeUndefined()
  })

  it('greys the marks with the device, and with the files they are from', () => {
    const device = node({ open_ports: 3, findings_critical: 1 })
    const group = createNodeGroup(device, callbacks)
    updateNodeGroup(group, device, false, 'greyed')
    expect(finding(group)!.fill()).toBe(UI.textMuted)
    updateNodeGroup(group, device, false, 'none')
    expect(finding(group)!.fill()).toBe(UI.alert)

    // The device is shown as usual, but the report is greyed out.
    device.host = host(1, {
      open_ports: 3,
      open_ports_display: 'dimmed',
      findings_critical: 1,
      findings_display: 'dimmed',
    })
    updateNodeGroup(group, device, false)
    expect(finding(group)!.fill()).toBe(UI.textMuted)
    expect(ports(group)!.opacity()).toBe(GREYED_OPACITY)
  })

  it('says in a line what the marks stand for', () => {
    expect(
      scanSummary(
        node({
          open_ports: 3,
          services: 'http,https,s7comm',
          findings_critical: 1,
          findings_high: 2,
        }),
      ),
    ).toBe('1 critical finding · 2 high findings · 3 open ports (http, https, s7comm)')
    expect(scanSummary(node({ open_ports: 1 }))).toBe('1 open port')
  })
})
