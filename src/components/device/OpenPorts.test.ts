import { afterEach, describe, expect, it } from 'vitest'
import { mount, type VueWrapper } from '@vue/test-utils'
import type { ServiceInfo } from '@/types/network'
import OpenPorts from './OpenPorts.vue'
import { hostDetail, script, service } from './fixtures'
import { howSure, scanFacts, serviceName, serviceProduct } from './scan'

describe('the open ports of a device, in its panel', () => {
  let wrapper: VueWrapper

  function open(services: ServiceInfo[]) {
    wrapper = mount(OpenPorts, { props: { services }, attachTo: document.body })
  }

  const ports = () => wrapper.findAll('[data-test="port"]')

  afterEach(() => wrapper.unmount())

  it('says everything the scans know of a port, and who said so', () => {
    open([
      service(102, {
        name: 'iso-tsap',
        app_protocol: 's7comm',
        product: 'Siemens S7 PLC',
        confidence: 0.9,
        sources: ['station.xml', 'office.xml'],
      }),
      service(22, {
        name: 'ssh',
        app_protocol: 'ssh',
        product: 'OpenSSH',
        version: '9.3',
        extra: 'protocol 2.0',
        confidence: 0.9,
        tools: ['nmap', 'nessus'],
      }),
      service(443, { name: 'https', app_protocol: 'https' }),
      service(161, { transport: 'udp' }),
    ])
    expect(wrapper.text()).toContain('Open ports (4)')
    const s7 = ports()[0].text()
    expect(s7).toContain('102/tcp')
    // purdungeon's name for it, and the scanner's own beside it.
    expect(s7).toContain('s7comm (iso-tsap)')
    expect(s7).toContain('Siemens S7 PLC')
    expect(s7).toContain('probed')
    expect(s7).toContain('station.xml, office.xml')
    const ssh = ports()[1].text()
    expect(ssh).toContain('OpenSSH 9.3 (protocol 2.0)')
    expect(ssh).toContain('nmap, nessus')
    // A name looked up by the port's number is said to be just that.
    expect(ports()[2].text()).toContain('named by its port number')
    expect(ports()[3].text()).toContain('161/udp')
    expect(ports()[3].text()).toContain('unknown')
    expect(ports()[3].text()).toContain('not identified')
  })

  it('keeps what a script printed short until it is asked for', async () => {
    const hostkey = '  256 3b:5e (ECDSA)\n  256 7a:10 (ED25519)'
    open([
      service(22, {
        scripts: [
          script('ssh-hostkey', hostkey),
          script('http-title', 'Login'),
          // Kept up to the cap; the scan printed more.
          script('http-enum', '/admin/: Possible admin folder', { bytes: 20_000 }),
        ],
      }),
    ])
    const [keys, title, long] = ports()[0].findAll('.text-xs > button, .text-xs > div.flex')
    // The first line stands for a script that printed several.
    expect(keys.text()).toContain('ssh-hostkey')
    expect(keys.text()).toContain('256 3b:5e (ECDSA)')
    expect(keys.text()).not.toContain('ED25519')
    expect(keys.element.tagName).toBe('BUTTON')
    // One line is all there is: nothing to open.
    expect(title.element.tagName).toBe('DIV')
    expect(title.text()).toContain('Login')

    await keys.trigger('click')
    expect(ports()[0].get('pre').text()).toBe(hostkey.trim())
    expect(keys.attributes('aria-expanded')).toBe('true')
    await keys.trigger('click')
    expect(ports()[0].find('pre').exists()).toBe(false)

    // An output that was cut says so, and where the rest is.
    await long.trigger('click')
    expect(ports()[0].text()).toContain('The first 8.0 KB of 19.5 KB')
    expect(ports()[0].text()).toContain('The rest is in station.xml')
  })

  it('lists a dozen ports and the rest on request', async () => {
    open(Array.from({ length: 40 }, (_, index) => service(1000 + index)))
    expect(ports().length).toBe(12)
    await wrapper
      .findAll('button')
      .find((button) => button.text() === 'Show the other 28')!
      .trigger('click')
    expect(ports().length).toBe(40)
  })
})

describe('what scans worked out about a device as a whole', () => {
  const evidence = (kind: string, value: string, confidence: number, sources: string[]) => ({
    id: 0,
    host_id: 1,
    kind,
    value,
    source_protocol: 'nmap',
    first_seen: 0,
    last_seen: 0,
    confidence,
    count: 1,
    sources,
  })
  const sighting = (label: string, tool: string, kind: 'scan' | 'capture') => ({
    source_id: 1,
    label,
    kind,
    tool,
    first_seen: 1_793_696_400,
    last_seen: 1_793_697_000,
  })

  it('lists the scanner’s guesses with its own accuracy, likeliest first', () => {
    const facts = scanFacts(
      hostDetail(1, {
        // As the backend lists evidence: by kind, most trusted first.
        evidence: [
          evidence('device-type', 'general purpose', 0.74, ['station.xml']),
          evidence('device-type', 'firewall', 0.6, ['station.nmap']),
          // The same type as another scanner spells it: said once.
          evidence('device-type', 'general-purpose', 0.5, ['station.nessus']),
          evidence('distance', '1 hop', 0.9, ['station.xml']),
          evidence('os', 'FreeBSD 13.0-RELEASE', 0.74, ['station.xml']),
          evidence('os-guess', 'FreeBSD 13.0-RELEASE', 0.93, ['station.xml']),
          evidence('os-guess', 'FreeBSD 12.2-RELEASE', 0.9, ['station.xml']),
          evidence('os-guess', 'OpenBSD 6.8', 0.87, ['station.xml']),
          evidence('uptime', '42.000 days (since Mon Sep 21 09:21:29 2026)', 0.5, ['station.xml']),
        ],
      }),
    )
    expect(facts.os.map((guess) => [guess.name, guess.accuracy])).toEqual([
      ['FreeBSD 13.0-RELEASE', 93],
      ['FreeBSD 12.2-RELEASE', 90],
      ['OpenBSD 6.8', 87],
    ])
    expect(facts.os[0].said).toBe('nmap, in station.xml')
    expect(facts.types).toEqual(['general purpose', 'firewall'])
    expect(facts.uptime).toBe('42.000 days (since Mon Sep 21 09:21:29 2026)')
    expect(facts.distance).toBe('1 hop')
  })

  it('names the one system a scan settled on when it rated none', () => {
    const facts = scanFacts(
      hostDetail(1, { evidence: [evidence('os', 'Linux Kernel 5.15', 0.6, ['scan.nessus'])] }),
    )
    expect(facts.os).toEqual([
      { name: 'Linux Kernel 5.15', accuracy: null, said: 'nmap, in scan.nessus' },
    ])
  })

  it('says when each scan looked at the device, and whether it logged in', () => {
    const facts = scanFacts(
      hostDetail(1, {
        evidence: [
          evidence('credentialed-scan', 'true', 1, ['station.nessus']),
          evidence('credentialed-scan', 'false', 1, ['other.nessus']),
          evidence('local-checks', 'smb', 1, ['station.nessus']),
        ],
        sightings: [
          sighting('station.pcap', 'capture', 'capture'),
          sighting('station.xml', 'nmap', 'scan'),
          sighting('station.nessus', 'nessus', 'scan'),
          sighting('other.nessus', 'nessus', 'scan'),
        ],
      }),
    )
    expect(facts.scans.map((visit) => [visit.label, visit.credentialed, visit.over])).toEqual([
      ['station.xml', null, null],
      ['station.nessus', true, 'smb'],
      ['other.nessus', false, null],
    ])
    expect(facts.scans[0].from).toBe(1_793_696_400)
  })

  it('puts a port’s service in words', () => {
    expect(howSure(service(80, { name: 'http', confidence: 0.9 }))).toBe('probed')
    expect(howSure(service(80, { name: 'http' }))).toBe('named by its port number')
    expect(serviceName(service(80, { name: 'www', app_protocol: 'http' }))).toBe('http (www)')
    expect(serviceName(service(80, { name: 'http', app_protocol: 'http' }))).toBe('http')
    expect(serviceName(service(9090, { name: 'zeus-admin' }))).toBe('zeus-admin')
    expect(serviceProduct(service(80, { product: 'nginx', version: '1.18.0' }))).toBe(
      'nginx 1.18.0',
    )
    expect(serviceProduct(service(80, { extra: 'protocol 2.0' }))).toBe('protocol 2.0')
    expect(serviceProduct(service(80))).toBe('')
  })
})
