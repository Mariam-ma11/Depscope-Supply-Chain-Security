// The cube from the logo, built from small cubes. On the first page it turns
// slowly. During a scan a light passes through it. After a scan the steps of
// the result come out of it, the most pressing ones the furthest.
import * as T from 'three'
import { RoomEnvironment } from 'three/examples/jsm/environments/RoomEnvironment.js'
import { RoundedBoxGeometry } from 'three/examples/jsm/geometries/RoundedBoxGeometry.js'
import { rtl } from './lang'
import type { Urgency } from './types'

export interface CubeState {
  mode: 'rest' | 'scan' | 'result'
  steps: Urgency[]
}
export interface CubeEvents {
  /** A weak cube was pushed back during the scan. */
  onCatch?: () => void
  /** A step was clicked after the scan. */
  onPick?: (step: number) => void
  /** The pointer is over a step, or over nothing. */
  onHover?: (step: number | null, x: number, y: number) => void
}

const N = 5
const GAP = 1.07
const colour: Record<Urgency, T.Color> = { today: new T.Color('#ff2f55'), week: new T.Color('#ff9a1a'), month: new T.Color('#ffe25c'), later: new T.Color('#e6f0ff') }
const reach: Record<Urgency, number> = { today: 1.5, week: 1, month: 0.62, later: 0.34 }
const cold = new T.Color('#12357f')
const light = new T.Color('#9dfbff')
const shades = [new T.Color('#0b3296'), new T.Color('#0a72b8'), new T.Color('#05cfe0')]
const noise = (n: number) => {
  const x = Math.sin(n * 127.1 + 3.7) * 43758.5453
  return x - Math.floor(x)
}
const smooth = (a: number, b: number, v: number) => {
  const x = Math.min(1, Math.max(0, (v - a) / (b - a)))
  return x * x * (3 - 2 * x)
}

interface Cell {
  home: T.Vector3
  out: T.Vector3 | null
  base: T.Color
  now: T.Color
  push: number
  speed: number
  flash: number
  depth: number
}

/** Outer cells on the three sides that face the reader, spread so that neighbours do not come out together. */
function places(cells: Cell[]): number[] {
  const open = cells.map((c, i) => ({ c, i })).filter(({ c }) => c.out).sort((a, b) => noise(a.i + 40) - noise(b.i + 40))
  const chosen: { c: Cell; i: number }[] = []
  while (open.length) {
    let best = 0
    let far = -1
    open.forEach(({ c }, k) => {
      const d = Math.min(4, ...chosen.map((x) => x.c.home.distanceTo(c.home)))
      if (d > far) [best, far] = [k, d]
    })
    chosen.push(open.splice(best, 1)[0]!)
  }
  return chosen.map((x) => x.i)
}

export function startCube(canvas: HTMLCanvasElement, first: CubeState, events: CubeEvents) {
  const still = matchMedia('(prefers-reduced-motion: reduce)').matches
  const renderer = new T.WebGLRenderer({ canvas, antialias: true, alpha: true, powerPreference: 'high-performance' })
  renderer.toneMapping = T.NeutralToneMapping
  const scene = new T.Scene()
  const pmrem = new T.PMREMGenerator(renderer)
  scene.environment = pmrem.fromScene(new RoomEnvironment(), 0.03).texture
  scene.environmentIntensity = 0.6
  const camera = new T.PerspectiveCamera(24, 1, 0.1, 200)
  const sun = new T.DirectionalLight('#ffffff', 2.6)
  sun.position.set(4, 14, 9)
  const rim = new T.DirectionalLight('#38e8ff', 2)
  rim.position.set(-12, 2, -6)
  const body = new T.Group()
  scene.add(sun, rim, body)

  const shape = new RoundedBoxGeometry(0.94, 0.94, 0.94, 4, 0.13)
  const skin = new T.MeshPhysicalMaterial({ roughness: 0.18, metalness: 0.25, clearcoat: 1, clearcoatRoughness: 0.1 })
  const mesh = new T.InstancedMesh(shape, skin, N ** 3)
  mesh.frustumCulled = false
  body.add(mesh)

  const mid = (N - 1) / 2
  const cells: Cell[] = []
  for (let x = 0; x < N; x++)
    for (let y = 0; y < N; y++)
      for (let z = 0; z < N; z++) {
        const i = cells.length
        const sides = [x === N - 1 && new T.Vector3(1, 0, 0), y === N - 1 && new T.Vector3(0, 1, 0), z === N - 1 && new T.Vector3(0, 0, 1)].filter((v) => v !== false)
        const f = (x + z + (N - 1 - y) * 0.4) / 9.6
        const base = f < 0.5 ? shades[0]!.clone().lerp(shades[1]!, f * 2) : shades[1]!.clone().lerp(shades[2]!, f * 2 - 1)
        base.multiplyScalar(0.86 + noise(i + 9) * 0.28)
        cells.push({ home: new T.Vector3(x - mid, y - mid, z - mid).multiplyScalar(GAP), out: sides.length ? sides[Math.floor(noise(i) * sides.length)]! : null, base, now: base.clone(), push: 0, speed: 0, flash: 0, depth: (x + y + z) / (3 * (N - 1)) })
      }
  const order = places(cells)
  const stepAt = new Map<number, number>()
  // Red light around the most pressing steps, and one light that travels with the scan.
  const lamps = Array.from({ length: 4 }, () => new T.PointLight('#ff2f55', 0, 5))
  const beam = new T.PointLight('#5ff6ff', 0, 9)
  body.add(...lamps, beam)

  let state = first
  let since = 0
  let clock = 0
  let hover = -1
  let turn = 0
  let spin = 0
  let drag: { x: number; moved: number } | null = null
  const fixed = new Set<string>()
  const pointer = new T.Vector2(9, 9)
  const ray = new T.Raycaster()
  const [M, P, S, C] = [new T.Matrix4(), new T.Vector3(), new T.Vector3(), new T.Color()]
  const none = new T.Quaternion()

  const assign = () => {
    stepAt.clear()
    if (state.mode !== 'result') return
    // A large project has hundreds of steps. The first ones of each kind are shown.
    const room: Record<Urgency, number> = { today: 10, week: 7, month: 5, later: 4 }
    let place = 0
    state.steps.forEach((u, k) => {
      if (room[u]-- > 0) stepAt.set(order[place++]!, k)
    })
  }
  assign()

  const fit = () => {
    const box = canvas.parentElement!.getBoundingClientRect()
    if (!box.width || !box.height) return
    renderer.setPixelRatio(Math.min(devicePixelRatio, 1.75))
    renderer.setSize(box.width, box.height, false)
    camera.aspect = box.width / box.height
    // The whole cube stays in the picture, also on a narrow screen.
    const far = 25.5 * Math.max(1, 1.02 / camera.aspect)
    camera.position.set(0.612, 0.5, 0.612).multiplyScalar(far)
    camera.lookAt(0, -0.1, 0)
    camera.updateProjectionMatrix()
  }
  const watch = new ResizeObserver(fit)
  watch.observe(canvas.parentElement!)
  fit()

  // A scan passes in rounds. Each round shows other weak cubes.
  const ROUND = 4.2
  const round = () => Math.floor(since / ROUND)
  const weak = (i: number) => state.mode === 'scan' && cells[i]!.out !== null && noise(i * 3.1 + round() * 17) > 0.86 && !fixed.has(i + ':' + round())

  function draw(dt: number) {
    const front = state.mode === 'scan' ? ((since % ROUND) / ROUND) * 1.5 - 0.2 : 9
    let lamp = 0
    for (const l of lamps) l.intensity *= 0.9
    cells.forEach((c, i) => {
      const step = stepAt.get(i)
      let aim = 0
      C.copy(c.base)
      let quick = 5
      if (state.mode === 'scan') {
        // Depth is measured from the corner next to the reader.
        const passed = smooth(-0.02, 0.06, front - (1 - c.depth))
        C.copy(cold).lerp(c.base, passed)
        if (weak(i) && passed > 0.5) {
          C.copy(colour.week)
          aim = 0.75
        }
        C.lerp(light, Math.exp(-(((front - (1 - c.depth)) * 13) ** 2)) * 0.85)
        quick = 12
      } else if (step !== undefined) {
        const wait = 0.25 + Math.min(step, 24) * 0.07
        if (since > wait || still) {
          C.copy(colour[state.steps[step]!])
          aim = reach[state.steps[step]!]
        }
      } else if (state.mode === 'rest' && c.out && !still) {
        aim = Math.max(0, Math.sin(clock * 0.55 + noise(i + 70) * 40) - 0.86) * 5.2
        if (aim > 0.02) C.lerp(light, Math.min(0.5, aim))
      }
      if (i === hover) aim += 0.22
      if (c.flash > 0) {
        c.flash -= dt * 1.6
        C.lerp(light, Math.max(0, c.flash))
      }
      if (still) c.push = aim
      else {
        // A light spring, so a cube overshoots a little when it comes out.
        // A slow computer draws fewer pictures, so the spring takes several small steps.
        for (let left = dt; left > 0; left -= 0.02) {
          const d = Math.min(left, 0.02)
          c.speed += (aim - c.push) * 90 * d - c.speed * 13 * d
          c.push += c.speed * d
        }
      }
      c.now.lerp(C, Math.min(1, dt * quick))
      P.copy(c.home)
      if (c.out) P.addScaledVector(c.out, c.push)
      mesh.setMatrixAt(i, M.compose(P, none, S.setScalar(1)))
      mesh.setColorAt(i, c.now)
      if (step !== undefined && state.steps[step] === 'today' && c.push > 0.5 && lamp < lamps.length) {
        lamps[lamp]!.position.copy(P).addScaledVector(c.out!, 0.9)
        lamps[lamp++]!.intensity = 20 + Math.sin(clock * 3 + i) * 6
      }
    })
    mesh.instanceMatrix.needsUpdate = true
    mesh.instanceColor!.needsUpdate = true
    beam.intensity = state.mode === 'scan' ? 60 : 0
    beam.position.setScalar((0.5 - front) * N * GAP * 0.9)

    if (!drag) {
      turn += spin * dt
      spin *= Math.exp(-dt * 2.5)
      // The cube always comes back to the side where the steps are.
      turn += (Math.round(turn / (Math.PI * 2)) * Math.PI * 2 - turn) * Math.min(1, dt * 0.9)
    }
    const look = pointer.x > 5 ? 0 : pointer.x * 0.12
    body.rotation.y = turn + (still ? 0 : Math.sin(clock * 0.35) * 0.13) + look
    body.position.y = still ? 0 : Math.sin(clock * 0.8) * 0.1
    renderer.render(scene, camera)
  }

  const find = (e: PointerEvent | MouseEvent) => {
    const box = canvas.getBoundingClientRect()
    // The page mirrors the picture in Arabic, so the pointer is mirrored too.
    pointer.set((((e.clientX - box.left) / box.width) * 2 - 1) * (rtl ? -1 : 1), 1 - ((e.clientY - box.top) / box.height) * 2)
    ray.setFromCamera(pointer, camera)
    mesh.boundingSphere = null
    const hit = ray.intersectObject(mesh)[0]
    return hit?.instanceId ?? -1
  }
  const useful = (i: number) => i >= 0 && (weak(i) || stepAt.has(i))
  const move = (e: PointerEvent) => {
    if (drag) {
      const dx = (e.clientX - drag.x) * (rtl ? -1 : 1)
      drag.x = e.clientX
      drag.moved += Math.abs(dx)
      turn += dx * 0.008
      spin = dx * 0.4
    }
    const i = find(e)
    hover = useful(i) ? i : -1
    canvas.style.cursor = hover >= 0 ? 'pointer' : drag ? 'grabbing' : 'grab'
    const box = canvas.getBoundingClientRect()
    events.onHover?.(hover >= 0 ? (stepAt.get(hover) ?? null) : null, e.clientX - box.left, e.clientY - box.top)
  }
  const leave = () => {
    hover = -1
    drag = null
    pointer.set(9, 9)
    events.onHover?.(null, 0, 0)
  }
  const down = (e: PointerEvent) => (drag = { x: e.clientX, moved: 0 })
  const up = (e: PointerEvent) => {
    const turned = drag !== null && drag.moved > 6
    drag = null
    if (turned) return
    // Cubes move, so the one that was under the pointer counts too.
    const i = useful(hover) ? hover : find(e)
    if (!useful(i)) return
    if (weak(i)) {
      fixed.add(i + ':' + round())
      cells[i]!.flash = 1
      events.onCatch?.()
    } else events.onPick?.(stepAt.get(i)!)
  }
  canvas.addEventListener('pointermove', move)
  canvas.addEventListener('pointerleave', leave)
  canvas.addEventListener('pointerdown', down)
  canvas.addEventListener('pointerup', up)

  let frame = 0
  let last = performance.now()
  let visible = true
  const eye = new IntersectionObserver(([x]) => (visible = x?.isIntersecting ?? true))
  eye.observe(canvas)
  const tick = (now: number) => {
    frame = requestAnimationFrame(tick)
    const dt = Math.min(0.25, (now - last) / 1000)
    last = now
    if (!visible) return
    clock += dt
    since += dt
    draw(dt)
  }
  frame = requestAnimationFrame(tick)

  return {
    set(next: CubeState) {
      if (next.mode !== state.mode) since = 0
      state = next
      hover = -1
      assign()
    },
    stop() {
      cancelAnimationFrame(frame)
      watch.disconnect()
      eye.disconnect()
      canvas.removeEventListener('pointermove', move)
      canvas.removeEventListener('pointerleave', leave)
      canvas.removeEventListener('pointerdown', down)
      canvas.removeEventListener('pointerup', up)
      shape.dispose()
      skin.dispose()
      pmrem.dispose()
      renderer.dispose()
    },
  }
}
