// OpenClaw Chat worker (v0.1.0) — plugin id: openclaw-chat.
//
// Runs inside Orca as a trusted worker (a plain Node.js process). It:
//  - keeps a persistent WebSocket connection to the local OpenClaw gateway
//    at ws://127.0.0.1:18789 ONLY (loopback: pairing auto-approval and the
//    gateway's security model both depend on the direct loopback path),
//  - performs the protocol-v4 `connect` handshake with its own Ed25519
//    device identity (generated once, persisted under
//    ~/.openclaw-orca-chat/device.json) and stores the device token the
//    gateway issues in hello-ok,
//  - reads the gateway auth token at runtime from the PC's own OpenClaw
//    config (%USERPROFILE%\.openclaw\openclaw.json -> gateway.auth.token).
//    No token or secret is ever hardcoded or written anywhere else,
//  - mirrors the gateway's Control UI webchat behaviour for the main
//    session (session key "agent:main:main"): chat.history catch-up,
//    chat.send with idempotency keys, live `chat` event rendering (the
//    `agent` event stream is used only for run lifecycle, never for body
//    text — rendering both would duplicate output),
//  - feeds the panel: header model/usage (sessions.list / describe, the
//    context percentage is computed here from totalTokens/contextTokens),
//    functional model + effort pickers (models.list + sessions.patch),
//    exec approvals (exec.approval.requested -> panel, resolved via
//    exec.approval.resolve; needs the operator.approvals scope),
//  - watches the project-status file maintained by the agent itself
//    (%USERPROFILE%\.openclaw\workspace\project-status.json) and pushes
//    it to the panel's project-status strip,
//  - serves a tiny diagnostics HTTP endpoint on 127.0.0.1:8792
//    (8791 belongs to the Muse Chat plugin):
//      GET /health -> { ok: true }                       (no auth)
//      GET /status -> non-sensitive status snapshot       (no message
//                     content, no tokens — safe for local diagnostics)
//
// Zero npm dependencies: the WebSocket client below is a minimal
// RFC 6455 implementation over node:net, and signing uses node:crypto.

import http from 'node:http'
import net from 'node:net'
import fs from 'node:fs'
import path from 'node:path'
import os from 'node:os'
import crypto from 'node:crypto'
import { fileURLToPath } from 'node:url'

const PLUGIN_DIR = path.dirname(fileURLToPath(import.meta.url))
const PLUGIN_VERSION = (() => {
  try {
    return JSON.parse(fs.readFileSync(path.join(PLUGIN_DIR, 'orca-plugin.json'), 'utf8')).version || '0.0.0'
  } catch {
    return '0.0.0'
  }
})()

const HTTP_PORT = 8792
const GATEWAY_HOST = '127.0.0.1'
const GATEWAY_PORT = 18789
let SESSION_KEY = 'agent:main:orca-panel'
let agentDisplayName = 'OpenClaw' // refreshed from agents.list after connect
const SCOPES = ['operator.read', 'operator.write', 'operator.approvals', 'operator.admin', 'operator.cron']
// The gateway validates client.id/mode against fixed enums (learned live
// 2026-12-04: ids webchat-ui/openclaw-control-ui/.../webchat/cli/
// gateway-client/...; modes webchat/cli/ui/backend/node/worker/probe/test).
// This client is a webchat-equivalent UI, so it identifies as webchat —
// NOT gateway-client/backend, which is the gateway's internal trust path
// whose self-declared scopes get cleared.
const CLIENT_ID = 'webchat'
const CLIENT_MODE = 'webchat'
const PLATFORM =
  process.platform === 'win32' ? 'windows' : process.platform === 'darwin' ? 'macos' : 'linux'
// v3 signature payloads bind platform + deviceFamily. The exact deviceFamily
// value for a desktop worker is not published; we send the platform string
// and fall back to a v2 signature if the gateway rejects v3 (see
// GATEWAY-API.md §1 and BUILD-REPORT.md).
const DEVICE_FAMILY = PLATFORM

const DATA_DIR = path.join(os.homedir(), '.openclaw-orca-chat')
const DEVICE_FILE = path.join(DATA_DIR, 'device.json')
const WORKER_LOG = path.join(DATA_DIR, 'worker.log')
const OPENCLAW_CONFIG = path.join(os.homedir(), '.openclaw', 'openclaw.json')
const PROJECT_STATUS_FILE =
  process.env.OPENCLAW_PROJECT_STATUS_PATH ||
  path.join(os.homedir(), '.openclaw', 'workspace', 'project-status.json')

const RPC_TIMEOUT_MS = 30000
const MAX_MESSAGES = 600

function wlog(line) {
  try {
    fs.appendFileSync(WORKER_LOG, `${new Date().toISOString()} ${line}\n`)
  } catch {
    // logging must never take the worker down
  }
}

let orcaRef = null
let httpServer = null

// ---------------------------------------------------------------------------
// Minimal WebSocket client (RFC 6455, client side, ws:// only)
// ---------------------------------------------------------------------------

class WsClient {
  constructor(url) {
    this.url = new URL(url)
    this.socket = null
    this.buffer = Buffer.alloc(0)
    this.fragments = []
    this.fragmentOpcode = 0
    this.open = false
    this.onMessage = null // (text: string) => void
    this.onClose = null // (reason: string) => void
    this.onError = null // (err: Error) => void
  }

  connect() {
    return new Promise((resolve, reject) => {
      const host = this.url.hostname
      const port = Number(this.url.port || 80)
      const key = crypto.randomBytes(16).toString('base64')
      const socket = net.connect(port, host)
      this.socket = socket
      let settled = false
      let handshaked = false
      let head = Buffer.alloc(0)

      const fail = (err) => {
        if (!settled) {
          settled = true
          reject(err)
        }
        if (this.onError) this.onError(err)
      }
      socket.once('error', fail)
      socket.on('connect', () => {
        const req =
          `GET ${this.url.pathname || '/'} HTTP/1.1\r\n` +
          `Host: ${host}:${port}\r\n` +
          'Upgrade: websocket\r\n' +
          'Connection: Upgrade\r\n' +
          `Sec-WebSocket-Key: ${key}\r\n` +
          'Sec-WebSocket-Version: 13\r\n' +
          // The gateway origin-checks webchat clients
          // (CONTROL_UI_ORIGIN_NOT_ALLOWED when absent). We connect over
          // loopback and the Control UI is served from the gateway's own
          // origin, so that is the origin we present.
          `Origin: http://${host}:${port}\r\n\r\n`
        socket.write(req)
      })
      socket.on('data', (chunk) => {
        if (!handshaked) {
          head = Buffer.concat([head, chunk])
          const idx = head.indexOf('\r\n\r\n')
          if (idx === -1) {
            if (head.length > 16384) fail(new Error('ws handshake response too large'))
            return
          }
          const headText = head.subarray(0, idx).toString('latin1')
          if (!/^HTTP\/1\.1 101/.test(headText)) {
            fail(new Error(`ws handshake refused: ${headText.split('\r\n')[0] || 'unknown'}`))
            socket.destroy()
            return
          }
          handshaked = true
          this.open = true
          settled = true
          resolve()
          const rest = head.subarray(idx + 4)
          if (rest.length) this.feed(rest)
          return
        }
        this.feed(chunk)
      })
      socket.on('close', () => {
        const wasOpen = this.open
        this.open = false
        if (!settled) {
          settled = true
          reject(new Error('ws closed during handshake'))
        }
        if (wasOpen && this.onClose) this.onClose('socket closed')
      })
    })
  }

  feed(chunk) {
    this.buffer = Buffer.concat([this.buffer, chunk])
    if (this.buffer.length > 96 * 1024 * 1024) {
      // Far beyond the gateway policy maxPayload (25 MiB default): bail out
      // rather than buffering forever.
      this.close()
      if (this.onError) this.onError(new Error('ws inbound buffer overflow'))
      return
    }
    for (;;) {
      const frame = this.tryParseFrame()
      if (!frame) return
      const { fin, opcode, payload } = frame
      if (opcode === 0x8) {
        this.close()
        if (this.onClose) this.onClose('close frame')
        return
      }
      if (opcode === 0x9) {
        this.sendFrame(0xA, payload)
        continue
      }
      if (opcode === 0xA) continue
      if (opcode === 0x0 || opcode === 0x1 || opcode === 0x2) {
        if (opcode !== 0x0) {
          this.fragments = [payload]
          this.fragmentOpcode = opcode
        } else {
          this.fragments.push(payload)
        }
        if (fin) {
          const full = Buffer.concat(this.fragments)
          this.fragments = []
          if (this.onMessage) this.onMessage(full.toString('utf8'))
        }
        continue
      }
      // Unknown opcode: ignore the frame.
    }
  }

  tryParseFrame() {
    const buf = this.buffer
    if (buf.length < 2) return null
    const fin = (buf[0] & 0x80) !== 0
    const opcode = buf[0] & 0x0f
    const masked = (buf[1] & 0x80) !== 0
    let len = buf[1] & 0x7f
    let off = 2
    if (len === 126) {
      if (buf.length < off + 2) return null
      len = buf.readUInt16BE(off)
      off += 2
    } else if (len === 127) {
      if (buf.length < off + 8) return null
      const big = buf.readBigUInt64BE(off)
      if (big > BigInt(64 * 1024 * 1024)) throw new Error('ws frame too large')
      len = Number(big)
      off += 8
    }
    let mask = null
    if (masked) {
      if (buf.length < off + 4) return null
      mask = buf.subarray(off, off + 4)
      off += 4
    }
    if (buf.length < off + len) return null
    let payload = buf.subarray(off, off + len)
    if (mask) {
      const out = Buffer.alloc(len)
      for (let i = 0; i < len; i++) out[i] = payload[i] ^ mask[i % 4]
      payload = out
    }
    this.buffer = buf.subarray(off + len)
    return { fin, opcode, payload }
  }

  sendFrame(opcode, payload) {
    if (!this.socket || !this.open) return false
    const data = Buffer.isBuffer(payload) ? payload : Buffer.from(String(payload))
    const mask = crypto.randomBytes(4)
    let header
    if (data.length < 126) {
      header = Buffer.alloc(2)
      header[1] = 0x80 | data.length
    } else if (data.length < 65536) {
      header = Buffer.alloc(4)
      header[1] = 0x80 | 126
      header.writeUInt16BE(data.length, 2)
    } else {
      header = Buffer.alloc(10)
      header[1] = 0x80 | 127
      header.writeBigUInt64BE(BigInt(data.length), 2)
    }
    header[0] = 0x80 | opcode
    const masked = Buffer.alloc(data.length)
    for (let i = 0; i < data.length; i++) masked[i] = data[i] ^ mask[i % 4]
    try {
      this.socket.write(Buffer.concat([header, mask, masked]))
      return true
    } catch {
      return false
    }
  }

  sendText(text) {
    return this.sendFrame(0x1, Buffer.from(text, 'utf8'))
  }

  close() {
    this.open = false
    try {
      this.sendFrame(0x8, Buffer.alloc(0))
    } catch {
      // ignore
    }
    try {
      this.socket?.destroy()
    } catch {
      // ignore
    }
  }
}

// ---------------------------------------------------------------------------
// Device identity (Ed25519) + gateway auth
// ---------------------------------------------------------------------------

function base64url(buf) {
  return Buffer.from(buf)
    .toString('base64')
    .replace(/\+/g, '-')
    .replace(/\//g, '_')
    .replace(/=+$/g, '')
}

let device = null // { privateKeyPem, publicKeyRawB64, deviceId, deviceToken }

function loadOrCreateDevice() {
  fs.mkdirSync(DATA_DIR, { recursive: true })
  if (fs.existsSync(DEVICE_FILE)) {
    try {
      const saved = JSON.parse(fs.readFileSync(DEVICE_FILE, 'utf8'))
      if (saved && saved.privateKeyPem && saved.deviceId) {
        device = saved
        return device
      }
    } catch {
      // fall through and regenerate
    }
  }
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519')
  const der = publicKey.export({ type: 'spki', format: 'der' })
  const rawPub = der.subarray(der.length - 32)
  device = {
    privateKeyPem: privateKey.export({ type: 'pkcs8', format: 'pem' }),
    publicKeyRawB64: base64url(rawPub),
    // Device id = public-key fingerprint (SHA-256 of the raw public key,
    // hex). The exact derivation is not fully published; if the gateway
    // answers DEVICE_AUTH_DEVICE_ID_MISMATCH on first run, this is the
    // line to revisit (see BUILD-REPORT.md).
    deviceId: crypto.createHash('sha256').update(rawPub).digest('hex'),
    deviceToken: ''
  }
  saveDevice()
  wlog(`device identity created id=${device.deviceId}`)
  return device
}

function saveDevice() {
  try {
    fs.writeFileSync(DEVICE_FILE, JSON.stringify(device, null, 1))
  } catch (e) {
    wlog(`saveDevice failed: ${String(e).slice(0, 160)}`)
  }
}

function readGatewayToken() {
  // Runtime-only read from the PC's own OpenClaw config. The value is used
  // in memory for the connect handshake and is never persisted by us,
  // never logged, never sent anywhere except the gateway itself.
  if (process.env.OPENCLAW_GATEWAY_TOKEN) return process.env.OPENCLAW_GATEWAY_TOKEN
  try {
    const cfg = JSON.parse(fs.readFileSync(OPENCLAW_CONFIG, 'utf8'))
    const t = cfg?.gateway?.auth?.token
    if (typeof t === 'string' && t) return t
  } catch (e) {
    wlog(`readGatewayToken failed: ${String(e).slice(0, 160)}`)
  }
  return ''
}

function signConnectPayload(version, fields) {
  // Canonical device-auth payload (pipe-joined). v3 appends platform and
  // deviceFamily to the v2 field set. Exact field order is reconstructed
  // from the official protocol documentation; the gateway's error code
  // DEVICE_AUTH_SIGNATURE_INVALID is what tells us if it ever disagrees,
  // and the client then falls back v3 -> v2 automatically.
  const base = [
    version,
    fields.deviceId,
    fields.clientId,
    fields.clientMode,
    fields.role,
    fields.scopesCsv,
    String(fields.signedAt),
    fields.tokenStr,
    fields.nonce
  ]
  if (version === 'v3') base.push(fields.platform, fields.deviceFamily)
  const payload = base.join('|')
  const key = crypto.createPrivateKey(device.privateKeyPem)
  const sig = crypto.sign(null, Buffer.from(payload, 'utf8'), key)
  return base64url(sig)
}

// ---------------------------------------------------------------------------
// Gateway client
// ---------------------------------------------------------------------------

const gw = {
  ws: null,
  connected: false,
  state: 'offline', // offline | connecting | online | auth-error | pairing
  detail: '',
  hello: null,
  grantedScopes: [],
  tickIntervalMs: 15000,
  lastFrameAt: 0,
  pending: new Map(), // rpc id -> { resolve, reject, timer }
  nextId: 1,
  backoffMs: 1000,
  stopped: false,
  sigVersion: 'v3',
  useDeviceToken: false,
  watchdog: null,
  reconnectTimer: null
}

const session = {
  sessionId: '',
  deltaCursor: null,
  row: null, // sessions.list/describe row for the main session
  models: [], // [{ id, name }]
  messages: [], // normalized: { id, role, text, ts, attachments? }
  streams: new Map(), // runId -> { text }
  activeRuns: new Set(),
  runActivity: new Map(), // runId -> last activity ts (for stale-run sweep)
  runStats: new Map(), // runId -> { startedAt, outputTokens } for the run footer
  optimistic: [] // { id, text, at } user messages we posted before their echo
}

const approvals = new Map() // id -> { id, title, command, cwd, host, at, raw }

let projectStatus = { present: false, data: null, updatedAt: 0, path: PROJECT_STATUS_FILE }

function approvalsEnabled() {
  return gw.grantedScopes.includes('operator.approvals')
}

function postToPanels(event, payload) {
  try {
    orcaRef?.panels.post(event, payload)
  } catch {
    // best-effort; the panel also polls
  }
}

function gwStatus() {
  return {
    connected: gw.connected,
    state: gw.state,
    detail: gw.detail,
    approvalsEnabled: approvalsEnabled(),
    grantedScopes: gw.grantedScopes
  }
}

// The dedicated panel session is exempted from the Docker sandbox: the
// gateway's per-session sandboxMode field is set to 'off' for THIS session
// key only, so it runs on the host with the same power as the agent's main
// session. Every other session (subagents, cron, heartbeat, any other key)
// keeps the global non-main sandbox. User decision 2026-12-05.
const PANEL_SESSION_KEY = 'agent:main:orca-panel'
let panelSandbox = 'unknown' // 'off' | 'denied' | 'unknown'
async function ensurePanelSandboxOff() {
  try {
    await rpc('sessions.patch', { key: PANEL_SESSION_KEY, sandboxMode: 'off' })
    if (panelSandbox !== 'off') wlog('panel session sandbox exemption applied (sandboxMode=off)')
    panelSandbox = 'off'
  } catch (e) {
    panelSandbox = 'denied'
    wlog(`panel sandbox exemption refused: ${String((e && e.message) || e).slice(0, 220)}`)
  }
}

function currentInfo() {
  const row = session.row || {}
  const totalTokens = typeof row.totalTokens === 'number' ? row.totalTokens : null
  const contextTokens = typeof row.contextTokens === 'number' ? row.contextTokens : null
  const contextPct =
    totalTokens != null && contextTokens != null && contextTokens > 0
      ? Math.round((totalTokens / contextTokens) * 1000) / 10
      : null
  return {
    agentName: agentDisplayName,
    version: PLUGIN_VERSION,
    gateway: gwStatus(),
    model: row.model || null,
    modelDisplayName: row.modelDisplayName || null,
    totalTokens,
    contextTokens,
    contextPct,
    thinkingLevel: row.thinkingLevel || null,
    thinkingLevels: Array.isArray(row.thinkingLevels) ? row.thinkingLevels : null,
    permissionMode: row.permissionMode || null,
    toolOverrides: row.toolOverrides || null,
    models: session.models,
    running: session.activeRuns.size > 0,
    sessionKey: SESSION_KEY,
    panelSandbox,
    projectStatus,
    pendingApprovals: [...approvals.values()]
  }
}

function pushInfo() {
  postToPanels('claw.info', currentInfo())
}

function rpc(method, params = {}, timeoutMs = RPC_TIMEOUT_MS) {
  return new Promise((resolve, reject) => {
    if (!gw.ws || !gw.connected) {
      reject(new Error('gateway not connected'))
      return
    }
    const id = String(gw.nextId++)
    const timer = setTimeout(() => {
      gw.pending.delete(id)
      reject(new Error(`rpc timeout: ${method}`))
    }, timeoutMs)
    gw.pending.set(id, { resolve, reject, timer })
    const sent = gw.ws.sendText(JSON.stringify({ type: 'req', id, method, params }))
    if (!sent) {
      clearTimeout(timer)
      gw.pending.delete(id)
      reject(new Error(`rpc send failed: ${method}`))
    }
  })
}

function failAllPending(err) {
  for (const [, p] of gw.pending) {
    clearTimeout(p.timer)
    p.reject(err)
  }
  gw.pending.clear()
}

async function connectGateway() {
  if (gw.stopped) return
  gw.state = gw.state === 'auth-error' || gw.state === 'pairing' ? gw.state : 'connecting'
  pushInfo()
  loadOrCreateDevice()
  const ws = new WsClient(`ws://${GATEWAY_HOST}:${GATEWAY_PORT}/`)
  gw.ws = ws
  let challenge = null
  let connectResolve = null
  let connectReject = null
  const connectPromise = new Promise((resolve, reject) => {
    connectResolve = resolve
    connectReject = reject
  })
  connectPromise.catch(() => {})
  connectLatchResolve = connectResolve

  ws.onMessage = (text) => {
    gw.lastFrameAt = Date.now()
    let frame
    try {
      frame = JSON.parse(text)
    } catch {
      return
    }
    if (frame.type === 'event' && frame.event === 'connect.challenge') {
      challenge = frame.payload || {}
      sendConnect(ws, challenge).catch((e) => connectReject(e))
      return
    }
    if (frame.type === 'res') {
      const p = gw.pending.get(String(frame.id))
      if (p) {
        gw.pending.delete(String(frame.id))
        clearTimeout(p.timer)
        if (frame.ok) p.resolve(frame.payload)
        else p.reject(Object.assign(new Error(frame.error?.message || 'rpc error'), { rpcError: frame.error }))
        return
      }
      // The connect response is handled by its own pending entry too;
      // nothing else should arrive here.
      return
    }
    if (frame.type === 'event') {
      handleGatewayEvent(frame.event, frame.payload || {})
    }
  }
  ws.onClose = (reason) => {
    const wasConnected = gw.connected
    gw.connected = false
    gw.hello = null
    if (gw.state === 'online') gw.state = 'offline'
    gw.detail = wasConnected ? `连接断开（${reason}），重连中…` : gw.detail
    failAllPending(new Error('gateway connection closed'))
    if (connectReject) connectReject(new Error(`closed: ${reason}`))
    pushInfo()
    scheduleReconnect()
  }
  ws.onError = (err) => {
    wlog(`ws error: ${String(err).slice(0, 200)}`)
  }

  try {
    await ws.connect()
  } catch (e) {
    gw.detail = `连不上网关（${String(e.message || e).slice(0, 120)}）`
    if (gw.state === 'connecting') gw.state = 'offline'
    pushInfo()
    scheduleReconnect()
    return
  }
  // Wait for the challenge (the gateway sends it first). Give it a bounded
  // window, then let the connect promise settle via the res handler below.
  const challengeDeadline = Date.now() + 10000
  while (!challenge && Date.now() < challengeDeadline && ws.open) {
    await new Promise((r) => setTimeout(r, 100))
  }
  if (!challenge) {
    gw.detail = '网关未发出 connect.challenge，已断开重试'
    wlog('no connect.challenge received within 10s')
    ws.close()
    return
  }
  try {
    const hello = await connectPromise
    onHelloOk(hello)
  } catch (e) {
    const code = e?.rpcError?.details?.code || ''
    const msg = e?.rpcError?.message || e.message || String(e)
    wlog(`connect rejected: code=${code} msg=${String(msg).slice(0, 200)}`)
    if (code === 'DEVICE_AUTH_SIGNATURE_INVALID' && gw.sigVersion === 'v3') {
      wlog('v3 signature rejected; falling back to v2 on next attempt')
      gw.sigVersion = 'v2'
      gw.backoffMs = 1000
      ws.close()
      scheduleReconnect(300)
      return
    }
    if (code === 'AUTH_TOKEN_MISMATCH' && device.deviceToken && !gw.useDeviceToken) {
      wlog('shared token mismatch; retrying once with the stored device token')
      gw.useDeviceToken = true
      ws.close()
      scheduleReconnect(300)
      return
    }
    if (/pair/i.test(code) || /pair/i.test(msg)) {
      gw.state = 'pairing'
      gw.detail = `设备待批准：在 OpenClaw 控制台批准本插件设备（device id: ${device.deviceId}），或在 PC 上运行 openclaw devices list 查看待批准项`
    } else if (/AUTH|TOKEN|SCOPE/i.test(code)) {
      gw.state = 'auth-error'
      gw.detail = `鉴权失败（${code || msg}）——检查 ~/.openclaw/openclaw.json 的 gateway.auth.token 是否变化`
    } else {
      gw.state = 'offline'
      gw.detail = `握手失败（${code || msg}）`
    }
    pushInfo()
    ws.close()
    scheduleReconnect(15000)
  }
}

async function sendConnect(ws, challenge) {
  const nonce = String(challenge.nonce || '')
  const signedAt = Date.now()
  const sharedToken = readGatewayToken()
  const authToken = gw.useDeviceToken && device.deviceToken ? device.deviceToken : sharedToken
  const signature = signConnectPayload(gw.sigVersion, {
    deviceId: device.deviceId,
    clientId: CLIENT_ID,
    clientMode: CLIENT_MODE,
    role: 'operator',
    scopesCsv: SCOPES.join(','),
    signedAt,
    tokenStr: authToken || '',
    nonce,
    platform: PLATFORM,
    deviceFamily: DEVICE_FAMILY
  })
  const id = String(gw.nextId++)
  const promise = new Promise((resolve, reject) => {
    const timer = setTimeout(() => {
      gw.pending.delete(id)
      reject(new Error('connect timeout'))
    }, 15000)
    gw.pending.set(id, { resolve, reject, timer })
  })
  const params = {
    minProtocol: 4,
    maxProtocol: 4,
    client: { id: CLIENT_ID, version: PLUGIN_VERSION, platform: PLATFORM, mode: CLIENT_MODE },
    role: 'operator',
    scopes: SCOPES,
    // 'approvals' is load-bearing: the gateway only DELIVERS approval
    // requests (exec.approval.requested etc.) to clients that declare the
    // approvals capability (or use the Control UI client id). Without it,
    // pending approvals never reach this worker live — they only surfaced
    // via the exec.approval.list reconcile after a reconnect. (Root-caused
    // 2026-12-05 from gateway source: canDeliverApprovals.)
    caps: ['approvals'],
    commands: [],
    permissions: {},
    auth: authToken ? { token: authToken } : {},
    locale: 'zh-CN',
    userAgent: `${CLIENT_ID}/${PLUGIN_VERSION}`,
    device: {
      id: device.deviceId,
      publicKey: device.publicKeyRawB64,
      signature,
      signedAt,
      nonce
    }
  }
  ws.sendText(JSON.stringify({ type: 'req', id, method: 'connect', params }))
  const hello = await promise
  // Resolve the outer connect promise in connectGateway via a side channel:
  connectSettle(hello)
  return hello
}

// sendConnect and connectGateway coordinate through this tiny latch.
let connectLatchResolve = null
function connectSettle(hello) {
  if (connectLatchResolve) {
    const r = connectLatchResolve
    connectLatchResolve = null
    r(hello)
  }
}

function scheduleReconnect(delay) {
  if (gw.stopped) return
  if (gw.reconnectTimer) return
  const wait = typeof delay === 'number' ? delay : gw.backoffMs
  gw.backoffMs = Math.min(30000, Math.max(1000, wait) * 2)
  gw.reconnectTimer = setTimeout(() => {
    gw.reconnectTimer = null
    connectGateway().catch((e) => wlog(`connectGateway crashed: ${String(e).slice(0, 200)}`))
  }, wait)
}

function onHelloOk(hello) {
  gw.connected = true
  gw.state = 'online'
  gw.detail = ''
  gw.backoffMs = 1000
  gw.hello = hello || {}
  gw.grantedScopes = Array.isArray(hello?.auth?.scopes) ? hello.auth.scopes : []
  if (typeof hello?.policy?.tickIntervalMs === 'number') {
    gw.tickIntervalMs = hello.policy.tickIntervalMs
  }
  if (hello?.auth?.deviceToken && hello.auth.deviceToken !== device.deviceToken) {
    device.deviceToken = hello.auth.deviceToken
    saveDevice()
    wlog('stored device token issued by gateway')
  }
  // Fresh connection: any run state from a previous socket is unverifiable
  // (end events may have been missed while disconnected). Reset it; the
  // history catch-up below re-seeds from the gateway's sessionInfo.
  session.activeRuns.clear()
  session.runActivity.clear()
  session.streams.clear()
  wlog(`gateway connected; scopes=${gw.grantedScopes.join(',') || '(none reported)'}`)
  if (!approvalsEnabled()) {
    wlog('operator.approvals scope NOT granted; approvals will be view-only')
  }
  pushInfo()
  // Post-connect catch-up: subscribe, pull history, refresh header info,
  // reconcile any approvals that were requested while we were away.
  ;(async () => {
    try {
      await rpc('sessions.messages.subscribe', { sessionKey: SESSION_KEY }).catch(() => {})
      await ensurePanelSandboxOff().catch(() => {})
      await refreshAgentName().catch(() => {})
      await catchUpHistory()
      await refreshSessionInfo()
      await reconcileApprovals()
    } catch (e) {
      wlog(`post-connect catch-up failed: ${String(e).slice(0, 200)}`)
    }
    pushInfo()
  })()
}

function startWatchdog() {
  if (gw.watchdog) return
  gw.watchdog = setInterval(() => {
    if (gw.connected && gw.lastFrameAt) {
      const silentMs = Date.now() - gw.lastFrameAt
      if (silentMs > gw.tickIntervalMs * 2 + 5000) {
        wlog(`gateway silent for ${silentMs}ms; forcing reconnect`)
        gw.ws?.close()
      }
    }
  }, 5000)
}

// ---------------------------------------------------------------------------
// Message normalization + event handling
// ---------------------------------------------------------------------------

function textFromContent(m) {
  if (!m || typeof m !== 'object') return ''
  if (typeof m.text === 'string') return m.text
  const parts = Array.isArray(m.content) ? m.content : Array.isArray(m.parts) ? m.parts : null
  if (parts) {
    return parts
      .map((p) => {
        if (typeof p === 'string') return p
        if (!p || typeof p !== 'object') return ''
        // Only genuine text parts count as chat text. Tool calls, tool
        // results, thinking/reasoning and media parts are session machinery,
        // not conversation — rendering them produced empty bubbles and raw
        // JSON bubbles in the panel (v0.2.4 bug).
        const t = String(p.type || '')
        if (t && t !== 'text') return ''
        if (typeof p.text === 'string') return p.text
        if (typeof p.content === 'string') return p.content
        return ''
      })
      .join('')
  }
  if (typeof m.content === 'string') return m.content
  return ''
}

// Tool-call parts of an assistant segment, rendered as muted process rows
// (official Control UI shows the full process: narration segments stay,
// each tool call is a chip line). Labels mirror the official wording.
const TOOL_LABELS = {
  exec: '已运行命令',
  process: '已运行脚本',
  wait: '已等待',
  read: '已读文件',
  write: '已写文件',
  edit: '已改文件',
  apply_patch: '已改文件',
  web_search: '已联网搜索',
  web_fetch: '已抓取网页',
  browser: '已操作浏览器',
  message: '已发消息',
  sessions_send: '已发消息',
  cron: '已操作定时任务',
  memory_search: '已查记忆',
  memory_get: '已读记忆'
}
function toolsFromContent(m) {
  const parts = Array.isArray(m?.content) ? m.content : Array.isArray(m?.parts) ? m.parts : null
  if (!parts) return undefined
  const out = []
  for (const p of parts) {
    if (!p || typeof p !== 'object') continue
    const t = String(p.type || '')
    if (t !== 'toolCall' && t !== 'tool_use' && t !== 'toolcall') continue
    const name = String(p.name || p.toolName || 'tool').slice(0, 60)
    // Expandable detail for the panel's tool rows: the command itself for
    // exec-like calls, otherwise the arguments as JSON. Capped so history
    // payloads stay small.
    let detail = ''
    const args = p.arguments ?? p.args ?? p.input
    if (args && typeof args === 'object') {
      detail = typeof args.command === 'string' ? args.command : JSON.stringify(args, null, 1)
    } else if (typeof args === 'string') detail = args
    out.push({
      id: String(p.id || `${name}-${out.length}`),
      name,
      label: TOOL_LABELS[name] || `已运行 ${name}`,
      detail: detail.slice(0, 3000)
    })
    if (out.length >= 12) break
  }
  return out.length ? out : undefined
}

function attachmentsFromMessage(m) {
  const src = Array.isArray(m?.attachments) ? m.attachments : []
  const out = []
  for (const a of src.slice(0, 6)) {
    if (!a || typeof a !== 'object') continue
    out.push({
      fileName: String(a.fileName || a.name || '附件').slice(0, 120),
      mimeType: String(a.mimeType || a.type || '').slice(0, 80)
    })
  }
  return out.length ? out : undefined
}

function normalizeTs(v) {
  if (typeof v === 'number' && v > 0) return v < 1e12 ? Math.round(v * 1000) : Math.round(v)
  return Date.now()
}

function normalizeMessage(m, fallbackId) {
  if (!m || typeof m !== 'object') return null
  // Full-process rendering (user request 2026-12-05, matching the official
  // Control UI): interim narration segments stay as their own messages and
  // tool calls render as muted chip rows. Tool RESULT bodies and system
  // injections still stay out — the chip already marks the call.
  const rawRole = String(m.role || m.sender || '').toLowerCase()
  if (rawRole.includes('tool') || rawRole === 'system') return null
  if (m.toolCallId || m.tool_call_id || m.isToolResult) return null
  const text = textFromContent(m)
  const atts = attachmentsFromMessage(m)
  const tools = toolsFromContent(m)
  if (!text.trim() && !atts && !tools) return null
  const role = m.role === 'user' || m.role === 'human' ? 'user' : 'assistant'
  const id = String(m.id || m.messageId || fallbackId || `m-${Date.now()}-${Math.random().toString(36).slice(2, 8)}`)
  const msg = { id, role, text, ts: normalizeTs(m.timestamp ?? m.ts ?? m.createdAt) }
  if (atts) msg.attachments = atts
  if (tools) msg.tools = tools
  return msg
}

function upsertMessage(msg, post = true) {
  if (!msg) return
  const idx = session.messages.findIndex((x) => x.id === msg.id)
  if (idx >= 0) {
    session.messages[idx] = { ...session.messages[idx], ...msg }
  } else {
    // Reconcile optimistic user echoes: same text, sent moments ago.
    if (msg.role === 'user') {
      const oi = session.optimistic.findIndex(
        (o) => o.text === msg.text && Date.now() - o.at < 30000
      )
      if (oi >= 0) {
        const old = session.optimistic.splice(oi, 1)[0]
        const existing = session.messages.find((x) => x.id === old.id)
        if (existing) existing.id = msg.id
        else session.messages.push(msg)
        if (post) postToPanels('claw.message', msg)
        return
      }
    }
    session.messages.push(msg)
  }
  session.messages.sort((a, b) => a.ts - b.ts)
  if (session.messages.length > MAX_MESSAGES) {
    session.messages = session.messages.slice(-MAX_MESSAGES)
  }
  if (post) postToPanels('claw.message', msg)
}

function finalizeStream(runId, finalMessage) {
  const stream = session.streams.get(runId)
  session.streams.delete(runId)
  session.activeRuns.delete(runId)
  session.runActivity.delete(runId)
  const stats = session.runStats.get(runId)
  session.runStats.delete(runId)
  let msg = finalMessage ? normalizeMessage(finalMessage, `run-${runId}`) : null
  if (!msg && stream && stream.text) {
    msg = { id: `run-${runId}`, role: 'assistant', text: stream.text, ts: Date.now() }
  }
  if (msg && stats && (stats.outputTokens > 0 || stats.startedAt)) {
    msg.stats = {
      outputTokens: stats.outputTokens || 0,
      durationMs: stats.startedAt ? Math.max(0, Date.now() - stats.startedAt) : 0
    }
  }
  if (msg) upsertMessage(msg)
  postToPanels('claw.streamEnd', { runId, message: msg || null })
  pushInfo()
}

function handleGatewayEvent(event, payload) {
  switch (event) {
    case 'chat': {
      if (payload.sessionKey && payload.sessionKey !== SESSION_KEY) return
      const runId = String(payload.runId || 'run')
      const state = String(payload.state || '')
      if (state === 'delta') {
        session.activeRuns.add(runId)
        session.runActivity.set(runId, Date.now())
        if (!session.runStats.has(runId)) session.runStats.set(runId, { startedAt: Date.now(), outputTokens: 0 })
        let s = session.streams.get(runId)
        if (!s) {
          s = { text: '', seg: 0, tool: 0 }
          session.streams.set(runId, s)
        }
        // Segment boundary: a replace whose text does not extend the
        // current segment means the previous narration segment finished
        // (tool execution follows). Emit it as its own message so the
        // process shows live, like the official UI; history dedup in
        // applyHistory removes the live copy once the transcript lands.
        const emitSegment = () => {
          if (!s.text.trim()) return
          s.seg += 1
          upsertMessage({ id: `run-${runId}-seg-${s.seg}`, role: 'assistant', text: s.text, ts: Date.now() })
        }
        if (typeof payload.deltaText === 'string') {
          if (payload.replace) {
            if (s.text && !payload.deltaText.startsWith(s.text)) emitSegment()
            s.text = payload.deltaText
          } else {
            s.text = s.text + payload.deltaText
          }
        } else if (payload.message) {
          const t = textFromContent(payload.message)
          if (t) {
            if (s.text && !t.startsWith(s.text)) emitSegment()
            s.text = t
          }
        }
        postToPanels('claw.stream', { runId, text: s.text })
        return
      }
      if (['final', 'done', 'complete', 'completed', 'end', 'error'].includes(state) || payload.message) {
        if (payload.errorMessage && !payload.message) {
          session.streams.delete(runId)
          session.activeRuns.delete(runId)
          session.runActivity.delete(runId)
          upsertMessage({
            id: `run-${runId}-error`,
            role: 'assistant',
            text: `（本轮出错：${String(payload.errorMessage).slice(0, 300)}）`,
            ts: Date.now()
          })
          postToPanels('claw.streamEnd', { runId, message: null })
          pushInfo()
          return
        }
        finalizeStream(runId, payload.message || null)
      }
      return
    }
    case 'agent': {
      // Lifecycle only — body text is rendered from `chat` events, never
      // from both streams (official guidance; avoids duplicate output).
      // NOTE: agent lifecycle events are broadcast for EVERY session of the
      // agent (main, heartbeat, cron, subagents). Only track a run here when
      // it provably belongs to the viewed session; other sessions' runs are
      // left to their own chat events. (v0.2.2 bug: unfiltered adds leaked
      // foreign runIds that never cleared, pinning the header on 正在干活.)
      const runId = payload.runId ? String(payload.runId) : null
      if (!runId) return
      const evKey = payload.sessionKey || payload.data?.sessionKey || null
      if (evKey && evKey !== SESSION_KEY) return
      if (payload.stream === 'usage') {
        // Per-run output tokens for the footer line (official UI parity).
        const n = Number(payload.data?.outputTokens)
        if (Number.isFinite(n) && n > 0 && (session.activeRuns.has(runId) || session.streams.has(runId) || evKey === SESSION_KEY)) {
          const st = session.runStats.get(runId) || { startedAt: 0, outputTokens: 0 }
          st.outputTokens = Math.max(st.outputTokens, n)
          session.runStats.set(runId, st)
        }
        return
      }
      if (payload.stream === 'tool') {
        // Live tool rows (official UI renders tool cards from agent events).
        if (!session._toolShapeLogged) {
          session._toolShapeLogged = true
          wlog(`agent tool event shape: ${JSON.stringify(payload).slice(0, 600)}`)
        }
        const d = payload.data || {}
        const phase = String(d.phase || d.status || payload.phase || '')
        const name = String(d.name || d.toolName || d.tool || payload.name || '')
        if (name && (!phase || /start|call|begin|running/i.test(phase))) {
          let s = session.streams.get(runId)
          if (!s) { s = { text: '', seg: 0, tool: 0 }; session.streams.set(runId, s) }
          // Flush pending narration before the tool row, preserving order.
          if (s.text.trim()) {
            s.seg += 1
            upsertMessage({ id: `run-${runId}-seg-${s.seg}`, role: 'assistant', text: s.text, ts: Date.now() })
            s.text = ''
            postToPanels('claw.stream', { runId, text: '' })
          }
          s.tool += 1
          const args = d.arguments ?? d.args ?? d.input
          let detail = ''
          if (args && typeof args === 'object') detail = typeof args.command === 'string' ? args.command : JSON.stringify(args, null, 1)
          else if (typeof args === 'string') detail = args
          upsertMessage({
            id: `run-${runId}-tool-${s.tool}`,
            role: 'assistant',
            text: '',
            ts: Date.now(),
            tools: [{ id: `live-${runId}-${s.tool}`, name, label: TOOL_LABELS[name] || `已运行 ${name}`, detail: detail.slice(0, 3000) }]
          })
        }
        return
      }
      if (payload.stream === 'lifecycle') {
        const phase = String(payload.phase || payload.data?.phase || '')
        if (phase === 'start') {
          if (evKey === SESSION_KEY || session.activeRuns.has(runId) || session.streams.has(runId)) {
            session.activeRuns.add(runId)
            session.runActivity.set(runId, Date.now())
            if (!session.runStats.has(runId)) session.runStats.set(runId, { startedAt: Date.now(), outputTokens: 0 })
            pushInfo()
          }
        } else if (phase === 'end' || phase === 'error' || phase === 'finishing') {
          session.runActivity.delete(runId)
          if (session.streams.has(runId)) finalizeStream(runId, null)
          else {
            session.runStats.delete(runId)
            if (session.activeRuns.delete(runId)) pushInfo()
          }
        }
      }
      return
    }
    case 'session.message': {
      if (payload.sessionKey && payload.sessionKey !== SESSION_KEY) return
      const m = payload.message || payload
      const msg = normalizeMessage(m)
      if (msg) upsertMessage(msg)
      return
    }
    case 'sessions.changed': {
      refreshSessionInfo().catch(() => {})
      return
    }
    case 'exec.approval.requested': {
      const a = normalizeApproval(payload)
      if (a) {
        approvals.set(a.id, a)
        postToPanels('claw.approval', a)
        pushInfo()
        wlog(`approval requested id=${a.id}`)
      }
      return
    }
    case 'exec.approval.resolved': {
      const id = String(payload.id || payload.approvalId || '')
      if (id && approvals.has(id)) {
        approvals.delete(id)
        pushInfo()
      }
      return
    }
    default:
      return
  }
}

function normalizeApproval(p) {
  if (!p || typeof p !== 'object') return null
  const id = String(p.id || p.approvalId || p.requestId || '')
  if (!id) return null
  // exec.approval.list entries nest everything under `request` and use
  // createdAtMs/expiresAtMs; live requested events are flat. Merge both
  // shapes (top level wins) — reading only the top level made reconciled
  // cards show no command and a fake "now" timestamp (v0.2.7 bug).
  const req = p.request && typeof p.request === 'object' ? p.request : {}
  const src = { ...req, ...p }
  const expiresAtMs = Number(src.expiresAtMs ?? src.expiresAt ?? 0)
  if (expiresAtMs && expiresAtMs < Date.now()) return null
  const cmdParts = []
  if (typeof src.command === 'string') cmdParts.push(src.command)
  if (Array.isArray(src.args)) cmdParts.push(src.args.map(String).join(' '))
  else if (typeof src.args === 'string') cmdParts.push(src.args)
  if (typeof src.rawCommand === 'string' && !cmdParts.length) cmdParts.push(src.rawCommand)
  const plan = src.systemRunPlan
  if (plan && !cmdParts.length) {
    if (Array.isArray(plan.argv)) cmdParts.push(plan.argv.map(String).join(' '))
    else if (typeof plan.rawCommand === 'string') cmdParts.push(plan.rawCommand)
  }
  // Which decisions this request actually offers. The gateway strips
  // 'allow-always' for commands that cannot become a standing rule (and
  // when the effective ask is 'always'), recording that in the request's
  // unavailableDecisions; resolving with a stripped decision is rejected
  // ("allow-always is unavailable for this command"). The panel renders
  // only the offered buttons — rendering all three unconditionally made
  // 总是允许 a dead button on such cards (user report 2026-12-05).
  const ALL_DECISIONS = ['allow-once', 'allow-always', 'deny']
  let allowedDecisions = ALL_DECISIONS.slice()
  const unavail = Array.isArray(src.unavailableDecisions) ? src.unavailableDecisions.map(String) : []
  if (unavail.length) allowedDecisions = allowedDecisions.filter((d) => !unavail.includes(d))
  if (String(src.ask || '') === 'always') allowedDecisions = allowedDecisions.filter((d) => d !== 'allow-always')
  if (!allowedDecisions.length) allowedDecisions = ['allow-once', 'deny']
  return {
    id,
    allowedDecisions,
    command: cmdParts.join(' ').trim().slice(0, 2000) || '(命令内容未随事件提供)',
    cwd: String(src.cwd || plan?.cwd || '').slice(0, 500),
    host: String(src.host || '').slice(0, 80),
    agentId: String(src.agentId || '').slice(0, 80),
    sessionKey: String(src.sessionKey || src.session?.key || plan?.sessionKey || '').slice(0, 200),
    at: normalizeTs(src.ts ?? src.createdAt ?? src.requestedAt ?? src.createdAtMs ?? src.requestedAtMs),
    raw: undefined
  }
}

async function catchUpHistory() {
  const params = { sessionKey: SESSION_KEY }
  if (session.deltaCursor) params.cursor = session.deltaCursor
  const res = await rpc('chat.history', params)
  const payload = res && typeof res === 'object' ? res : {}
  if (payload.kind === 'reset') {
    session.deltaCursor = null
    const again = await rpc('chat.history', { sessionKey: SESSION_KEY })
    return applyHistory(again || {})
  }
  return applyHistory(payload)
}

function applyHistory(payload) {
  const list = Array.isArray(payload.messages) ? payload.messages : []
  if (payload.deltaCursor) session.deltaCursor = payload.deltaCursor
  const sid = payload.sessionId || payload.sessionInfo?.sessionId
  if (sid) session.sessionId = String(sid)
  if (list.length) {
    if (!session.messages.length || payload.kind !== 'delta') {
      const normalized = list.map((m) => normalizeMessage(m)).filter(Boolean)
      if (normalized.length) {
        // Merge, keeping anything already known (e.g. optimistic echoes).
        const byId = new Map(session.messages.map((m) => [m.id, m]))
        for (const m of normalized) byId.set(m.id, { ...byId.get(m.id), ...m })
        session.messages = [...byId.values()].sort((a, b) => a.ts - b.ts).slice(-MAX_MESSAGES)
      }
    } else {
      for (const m of list) upsertMessage(normalizeMessage(m), false)
    }
    // Drop live-captured segment/tool messages once the transcript carries
    // the same content (matched by text / tool label), avoiding doubles.
    const liveRe = /-(seg|tool)-\d+$/
    if (session.messages.some((m) => liveRe.test(m.id))) {
      const texts = new Set(session.messages.filter((m) => !liveRe.test(m.id) && m.text).map((m) => m.text.trim()))
      const labels = new Set()
      for (const m of session.messages) {
        if (liveRe.test(m.id)) continue
        for (const t of m.tools || []) labels.add(t.label)
      }
      session.messages = session.messages.filter((m) => {
        if (!liveRe.test(m.id)) return true
        if (m.text && texts.has(m.text.trim())) return false
        if ((m.tools || []).length && m.tools.every((t) => labels.has(t.label))) return false
        return true
      })
    }
    postToPanels('claw.history', { messages: session.messages })
  }
  if (payload.sessionInfo) {
    const active = payload.sessionInfo.activeRunIds
    if (Array.isArray(active)) {
      session.activeRuns = new Set(active.map(String))
      const now = Date.now()
      for (const id of session.activeRuns) {
        if (!session.runActivity.has(id)) session.runActivity.set(id, now)
      }
      for (const id of [...session.runActivity.keys()]) {
        if (!session.activeRuns.has(id)) session.runActivity.delete(id)
      }
    }
  }
}

async function refreshAgentName() {
  // The header shows the agent's own configured name (identity), read from
  // the gateway — never a name baked into the plugin.
  const res = await rpc('agents.list', {})
  const rows = Array.isArray(res) ? res : res?.agents || res?.items || []
  if (!rows.length) return
  const agentId = SESSION_KEY.split(':')[1] || 'main'
  const row = rows.find((r) => r && (r.id === agentId || r.agentId === agentId)) ||
    rows.find((r) => r && (r.isDefault || r.default)) || rows[0]
  const name = row?.identity?.name || row?.name || row?.displayName || ''
  if (name) {
    agentDisplayName = String(name).slice(0, 60)
    pushInfo()
  }
}

async function refreshSessionInfo() {
  if (!gw.connected) return
  try {
    const res = await rpc('sessions.list', {})
    const rows = Array.isArray(res) ? res : res?.sessions || res?.items || res?.rows || []
    let row = rows.find((r) => r && (r.key === SESSION_KEY || r.sessionKey === SESSION_KEY))
    if (!row) {
      try {
        const one = await rpc('sessions.describe', { key: SESSION_KEY })
        row = one?.session || one?.row || one || null
      } catch {
        row = null
      }
    }
    if (row) session.row = row
  } catch (e) {
    wlog(`sessions.list failed: ${String(e).slice(0, 160)}`)
  }
  try {
    const res = await rpc('models.list', { view: 'configured' })
    const list = Array.isArray(res) ? res : res?.models || res?.items || []
    session.models = list
      .map((m) => {
        if (!m || typeof m !== 'object') return null
        const id = String(m.id || m.model || m.key || '')
        if (!id) return null
        return {
          id,
          name: String(m.name || m.displayName || m.label || id),
          contextWindow: m.contextWindow || m.contextTokens || m.maxContextTokens || null,
          isDefault: Boolean(m.isDefault || m.default)
        }
      })
      .filter(Boolean)
  } catch {
    // model picker simply stays with whatever we already have
  }
  pushInfo()
}

async function reconcileApprovals() {
  if (!gw.connected) return
  try {
    const res = await rpc('exec.approval.list', {})
    const list = Array.isArray(res) ? res : res?.approvals || res?.items || res?.pending || []
    const next = new Map()
    for (const item of list) {
      const a = normalizeApproval(item)
      if (a) next.set(a.id, a)
    }
    // Diff against what the panels already know: surface NEW approvals as
    // events (this poll is also the safety net if a live event is missed),
    // and push fresh info whenever the pending set changes either way.
    let changed = next.size !== approvals.size
    for (const [id, a] of next) {
      if (!approvals.has(id)) {
        changed = true
        postToPanels('claw.approval', a)
        wlog(`approval pending id=${id} (via list poll)`)
      }
    }
    approvals.clear()
    for (const [id, a] of next) approvals.set(id, a)
    if (changed) pushInfo()
  } catch {
    // method may not exist on this gateway build; live events still cover us
  }
}

// Continuous approval poll while connected (5 s): an approval the agent
// raises must reach the panel promptly even if a broadcast is missed.
setInterval(() => {
  if (gw.connected && approvalsEnabled()) reconcileApprovals().catch(() => {})
}, 5000)

// ---------------------------------------------------------------------------
// Project status (maintained by the agent in its own workspace)
// ---------------------------------------------------------------------------

function loadProjectStatus() {
  try {
    if (fs.existsSync(PROJECT_STATUS_FILE)) {
      const data = JSON.parse(fs.readFileSync(PROJECT_STATUS_FILE, 'utf8'))
      const st = fs.statSync(PROJECT_STATUS_FILE)
      projectStatus = { present: true, data, updatedAt: st.mtimeMs, path: PROJECT_STATUS_FILE }
    } else {
      projectStatus = { present: false, data: null, updatedAt: 0, path: PROJECT_STATUS_FILE }
    }
  } catch (e) {
    projectStatus = { present: false, data: null, updatedAt: 0, path: PROJECT_STATUS_FILE, error: String(e).slice(0, 120) }
  }
  postToPanels('claw.status', projectStatus)
  pushInfo()
}

function watchProjectStatus() {
  loadProjectStatus()
  try {
    const dir = path.dirname(PROJECT_STATUS_FILE)
    if (fs.existsSync(dir)) {
      fs.watch(dir, (_event, filename) => {
        if (!filename || String(filename) === path.basename(PROJECT_STATUS_FILE)) {
          loadProjectStatus()
        }
      })
    }
  } catch {
    // polling below still covers it
  }
  setInterval(loadProjectStatus, 15000)
}

// ---------------------------------------------------------------------------
// Panel requests (panel -> worker via orca.plugin.request) + lifecycle
// ---------------------------------------------------------------------------

function registerPanelHandlers(orca) {
  orca.panels.handle('claw.info', async () => currentInfo())

  orca.panels.handle('claw.history', async () => ({ messages: session.messages }))

  orca.panels.handle('claw.status', async () => projectStatus)

  orca.panels.handle('claw.send', async ({ text, attachments } = {}) => {
    const body = typeof text === 'string' ? text : ''
    const atts = (Array.isArray(attachments) ? attachments : [])
      .filter((a) => a && typeof a.content === 'string' && a.content)
      .slice(0, 6)
      .map((a) => ({
        type: 'image',
        mimeType: typeof a.mimeType === 'string' ? a.mimeType : 'application/octet-stream',
        fileName: typeof a.fileName === 'string' ? a.fileName.slice(0, 120) : 'attachment',
        content: a.content
      }))
    if (!body.trim() && !atts.length) return { ok: false, error: 'empty message' }
    if (!gw.connected) return { ok: false, error: '网关未连接' }
    const id = `opt-${crypto.randomUUID()}`
    session.optimistic.push({ id, text: body, at: Date.now() })
    const optimistic = { id, role: 'user', text: body, ts: Date.now() }
    if (atts.length) {
      optimistic.attachments = atts.map((a) => ({ fileName: a.fileName, mimeType: a.mimeType }))
    }
    upsertMessage(optimistic)
    try {
      const params = {
        sessionKey: SESSION_KEY,
        message: body,
        idempotencyKey: crypto.randomUUID()
      }
      if (atts.length) params.attachments = atts
      await rpc('chat.send', params)
      return { ok: true, id }
    } catch (e) {
      wlog(`chat.send failed: ${String(e).slice(0, 200)}`)
      return { ok: false, error: String(e).slice(0, 200) }
    }
  })

  orca.panels.handle('claw.setModel', async ({ model } = {}) => {
    if (!model || typeof model !== 'string') return { ok: false, error: 'bad model' }
    try {
      await rpc('sessions.patch', { key: SESSION_KEY, model })
      await refreshSessionInfo()
      return { ok: true, info: currentInfo() }
    } catch (e) {
      return { ok: false, error: String(e).slice(0, 200) }
    }
  })

  orca.panels.handle('claw.setThinking', async ({ level } = {}) => {
    if (!level || typeof level !== 'string') return { ok: false, error: 'bad level' }
    try {
      await rpc('sessions.patch', { key: SESSION_KEY, thinkingLevel: level })
      await refreshSessionInfo()
      return { ok: true, info: currentInfo() }
    } catch (e) {
      return { ok: false, error: String(e).slice(0, 200) }
    }
  })

  // v0.2.0: generic allowlisted RPC for the feature pages (sessions, usage,
  // skills, plugins, cron, config view, logs, channels, agents). config.get
  // results are redacted worker-side so secrets never reach the panel.
  const RPC_ALLOW = new Set([
    'sessions.list', 'sessions.describe', 'sessions.usage', 'sessions.create', 'sessions.delete',
    'usage.status', 'skills.status', 'plugins.list', 'plugins.inspect',
    'cron.list', 'cron.get', 'cron.runs', 'cron.status', 'cron.add', 'cron.update', 'cron.remove', 'cron.run',
    'config.get', 'config.schema', 'logs.tail', 'channels.status', 'agents.list', 'models.list',
    'exec.approval.list'
  ])
  const redact = (v, depth = 0) => {
    if (depth > 8 || v === null || typeof v !== 'object') return v
    if (Array.isArray(v)) return v.map((x) => redact(x, depth + 1))
    const out = {}
    for (const [k, val] of Object.entries(v)) {
      out[k] = /token|secret|password|passwd|api[-_]?key|auth/i.test(k) && typeof val === 'string'
        ? '••••••'
        : redact(val, depth + 1)
    }
    return out
  }
  orca.panels.handle('claw.rpc', async ({ method, params } = {}) => {
    if (!method || !RPC_ALLOW.has(method)) return { ok: false, error: `method not allowed: ${method}` }
    try {
      const res = await rpc(method, params && typeof params === 'object' ? params : {})
      return { ok: true, result: method === 'config.get' ? redact(res) : res }
    } catch (e) {
      return { ok: false, error: String(e).slice(0, 300) }
    }
  })

  orca.panels.handle('claw.setPermission', async ({ mode } = {}) => {
    const allowed = ['read-only', 'guarded', 'workspace', 'full']
    if (mode !== null && !allowed.includes(mode)) return { ok: false, error: 'bad mode' }
    try {
      await rpc('sessions.patch', { key: SESSION_KEY, permissionMode: mode })
      await refreshSessionInfo()
      return { ok: true, info: currentInfo() }
    } catch (e) {
      return { ok: false, error: String(e).slice(0, 200) }
    }
  })

  orca.panels.handle('claw.setWebSearch', async ({ value } = {}) => {
    if (value !== true && value !== false && value !== null) return { ok: false, error: 'bad value' }
    try {
      const overrides = { ...(session.row?.toolOverrides || {}) }
      if (value === null) delete overrides.webSearch
      else overrides.webSearch = value
      await rpc('sessions.patch', { key: SESSION_KEY, toolOverrides: overrides })
      await refreshSessionInfo()
      return { ok: true, info: currentInfo() }
    } catch (e) {
      return { ok: false, error: String(e).slice(0, 200) }
    }
  })

  orca.panels.handle('claw.setSession', async ({ key } = {}) => {
    if (!key || typeof key !== 'string' || !key.includes(':')) return { ok: false, error: 'bad key' }
    if (key === SESSION_KEY) return { ok: true, info: currentInfo() }
    try {
      await rpc('sessions.messages.unsubscribe', { sessionKey: SESSION_KEY }).catch(() => {})
      SESSION_KEY = key
      session.messages = []
      session.deltaCursor = null
      session.sessionId = null
      session.row = {}
      await rpc('sessions.messages.subscribe', { sessionKey: SESSION_KEY }).catch(() => {})
      await catchUpHistory().catch(() => {})
      await refreshSessionInfo()
      postToPanels('claw.history', { messages: session.messages })
      return { ok: true, info: currentInfo() }
    } catch (e) {
      return { ok: false, error: String(e).slice(0, 200) }
    }
  })

  orca.panels.handle('claw.approve', async ({ id, decision } = {}) => {
    const allowed = ['allow-once', 'allow-always', 'deny']
    if (!id || !allowed.includes(decision)) return { ok: false, error: 'bad approval' }
    if (!approvalsEnabled()) return { ok: false, error: 'approvals scope not granted' }
    try {
      await rpc('exec.approval.resolve', { id: String(id), decision })
      approvals.delete(String(id))
      pushInfo()
      return { ok: true }
    } catch (e) {
      return { ok: false, error: String(e).slice(0, 200) }
    }
  })
}

// Diagnostics HTTP endpoint (127.0.0.1:8792). No message content, no tokens.
function startHttpServer() {
  if (httpServer) return
  httpServer = http.createServer((req, res) => {
    const send = (code, obj) => {
      res.writeHead(code, { 'Content-Type': 'application/json; charset=utf-8' })
      res.end(JSON.stringify(obj))
    }
    try {
      const url = new URL(req.url || '/', `http://127.0.0.1:${HTTP_PORT}`)
      if (req.method === 'GET' && url.pathname === '/health') return send(200, { ok: true })
      if (req.method === 'GET' && url.pathname === '/status') {
        const info = currentInfo()
        return send(200, {
          ok: true,
          version: PLUGIN_VERSION,
          gateway: info.gateway,
          model: info.model,
          contextPct: info.contextPct,
          messages: session.messages.length,
          pendingApprovals: info.pendingApprovals.length
        })
      }
      return send(404, { ok: false, error: 'not found' })
    } catch (e) {
      return send(500, { ok: false, error: String(e).slice(0, 120) })
    }
  })
  httpServer.on('error', (e) => wlog(`http server error: ${String(e).slice(0, 160)}`))
  httpServer.listen(HTTP_PORT, '127.0.0.1', () =>
    wlog(`diagnostics http on 127.0.0.1:${HTTP_PORT}`)
  )
}

export default async function activate(orca) {
  orcaRef = orca
  try {
    fs.mkdirSync(DATA_DIR, { recursive: true })
  } catch {
    // data dir creation is retried by loadOrCreateDevice
  }
  loadOrCreateDevice()
  registerPanelHandlers(orca)
  startHttpServer()
  startWatchdog()
  watchProjectStatus()
  connectGateway().catch((e) => wlog(`initial connect failed: ${String(e).slice(0, 200)}`))
  setInterval(() => {
    if (gw.connected) refreshSessionInfo().catch(() => {})
  }, 30000)
  // While a run is active, pull history deltas so completed narration
  // segments and tool rows reach the panel live (full-process view),
  // instead of only appearing when the run ends.
  setInterval(() => {
    if (gw.connected && session.activeRuns.size) catchUpHistory().catch(() => {})
  }, 4000)
  // Stale-run sweep: a run with no chat/lifecycle activity for 20 minutes is
  // treated as finished for display purposes (its end event was missed or
  // the run died silently). Prevents a leaked runId from pinning the header
  // on 正在干活 forever.
  setInterval(() => {
    if (!session.activeRuns.size) return
    const cutoff = Date.now() - 20 * 60 * 1000
    let changed = false
    for (const id of [...session.activeRuns]) {
      const last = session.runActivity.get(id) || 0
      if (last < cutoff) {
        session.activeRuns.delete(id)
        session.runActivity.delete(id)
        if (session.streams.has(id)) finalizeStream(id, null)
        changed = true
        wlog(`swept stale run ${id} (no activity for 20m)`)
      }
    }
    if (changed) pushInfo()
  }, 60000)
  pushInfo()
  wlog(`openclaw-chat worker v${PLUGIN_VERSION} activated`)
}

export async function deactivate() {
  gw.stopped = true
  if (gw.reconnectTimer) clearTimeout(gw.reconnectTimer)
  if (gw.watchdog) clearInterval(gw.watchdog)
  try {
    gw.ws?.close()
  } catch {
    // already closed
  }
  if (httpServer) {
    await new Promise((resolve) => httpServer.close(resolve))
    httpServer = null
  }
}
