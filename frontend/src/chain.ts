// The 3D chain on the front page. Scrolling moves the scan along the chain.
import * as T from 'three'
import { RoomEnvironment } from 'three/examples/jsm/environments/RoomEnvironment.js'
import { EffectComposer } from 'three/examples/jsm/postprocessing/EffectComposer.js'
import { OutputPass } from 'three/examples/jsm/postprocessing/OutputPass.js'
import { RenderPass } from 'three/examples/jsm/postprocessing/RenderPass.js'
import { UnrealBloomPass } from 'three/examples/jsm/postprocessing/UnrealBloomPass.js'

export const clamp = (v: number, lo = 0, hi = 1) => Math.min(hi, Math.max(lo, v))
export const mix = (a: number, b: number, t: number) => a + (b - a) * t
export const smooth = (a: number, b: number, v: number) => {
  const x = clamp((v - a) / (b - a))
  return x * x * (3 - 2 * x)
}
export const vec = (x = 0, y = 0, z = 0) => new T.Vector3(x, y, z)

/** One chain link: a rounded bar bent into a loop. */
export class Loop extends T.Curve<T.Vector3> {
  getPoint(t: number) {
    const s = 0.66
    const r = 0.64
    let d = t * (4 * s + 2 * Math.PI * r)
    if (d < 2 * s) return vec(-s + d, r)
    d -= 2 * s
    if (d < Math.PI * r) return vec(s + r * Math.sin(d / r), r * Math.cos(d / r))
    d -= Math.PI * r
    if (d < 2 * s) return vec(s - d, -r)
    d -= 2 * s
    return vec(-s - r * Math.sin(d / r), -r * Math.cos(d / r))
  }
}

export const PITCH = 2 * (0.66 + 0.64) - 2 * 0.285 + 0.02

interface Link {
  p: T.Vector3
  q: T.Quaternion
  t: T.Vector3
  s: number
  u: number
  i: number
  n: number
}
interface Branch extends Link {
  b: number
  r: number
  c: T.Color
  bad: boolean
}

function chain(points: T.Vector3[], scale: number): Link[] {
  const curve = new T.CatmullRomCurve3(points)
  const length = curve.getLength()
  const n = Math.floor(length / (PITCH * scale))
  return Array.from({ length: n }, (_, i) => {
    const u = (i + 0.5) / n
    const t = curve.getTangentAt(u).normalize()
    const z = vec().crossVectors(t, Math.abs(t.y) > 0.9 ? vec(0, 0, 1) : vec(0, 1, 0)).normalize()
    const y = vec().crossVectors(z, t)
    const twist = new T.Quaternion().setFromAxisAngle(vec(1, 0, 0), (i % 2 ? Math.PI / 2 : 0) + 0.5 + i * 0.05)
    const q = new T.Quaternion().setFromRotationMatrix(new T.Matrix4().makeBasis(t, y, z)).multiply(twist)
    return { p: curve.getPointAt(u), q, t, s: length / (n * PITCH), u, i, n }
  })
}

export function startChain(canvas: HTMLCanvasElement, story: HTMLElement): () => void {
  const still = matchMedia('(prefers-reduced-motion: reduce)').matches
  const renderer = new T.WebGLRenderer({ canvas, antialias: false, powerPreference: 'high-performance' })
  renderer.toneMapping = T.NeutralToneMapping

  const scene = new T.Scene()
  const paint = document.createElement('canvas')
  paint.width = 1440
  paint.height = 800
  const brush = paint.getContext('2d')!
  const light = brush.createRadialGradient(1010, 380, 40, 900, 400, 1250)
  ;['#1550b8', '#07205c', '#040d2e'].forEach((c, i) => light.addColorStop(i / 2, c))
  brush.fillStyle = light
  brush.fillRect(0, 0, 1440, 800)
  const sky = new T.CanvasTexture(paint)
  sky.colorSpace = T.SRGBColorSpace
  scene.background = sky
  const fog = new T.Fog('#07205c', 34, 80)
  scene.fog = fog
  const pmrem = new T.PMREMGenerator(renderer)
  scene.environment = pmrem.fromScene(new RoomEnvironment(), 0.02).texture
  scene.environmentIntensity = 0.62

  const camera = new T.PerspectiveCamera(26, 1, 0.1, 200)
  const key = new T.DirectionalLight('#ffffff', 2.6)
  key.position.set(-6, 10, 12)
  const rim = new T.DirectionalLight('#38d5f0', 1.8)
  rim.position.set(9, -4, -3)
  scene.add(key, rim)

  const shape = new T.TubeGeometry(new Loop(), 96, 0.285, 20, true)
  const metal = (o: T.MeshPhysicalMaterialParameters = {}) =>
    new T.MeshPhysicalMaterial({ roughness: 0.18, metalness: 0.45, clearcoat: 1, clearcoatRoughness: 0.1, ...o })

  const main = chain([vec(-7.5, -15, -6), vec(-3.4, -8, -1), vec(-0.3, -2.6, 1), vec(0.35, 1.6, 1), vec(3.2, 6.4, -1.5), vec(8.5, 13, -8)], 1.42)
  const weakLink = main.reduce((a, b) => (a.p.length() < b.p.length() ? a : b))
  const offset = weakLink.p.clone()
  main.forEach((l) => l.p.sub(offset))
  const at = (k: number) => main[clamp(main.indexOf(weakLink) + k, 0, main.length - 1)]!.p
  const branches: [number, number[][]][] = [
    [1, [[5, 1.5, 3], [10, 1, 1], [14, 5, -3]]],
    [2, [[-4, 3, -3], [-7, 8, -6], [-5, 13, -9]]],
    [-1, [[5, -2, -2], [8, -6, -5], [13, -8, -8]]],
    [-2, [[-4, -1, 3], [-8, -4, 2], [-9, -9, -2]]],
    [3, [[3, -1, -5], [9, 1, -9], [15, -1, -13]]],
    [-3, [[4, -3, 3], [7, -8, 2], [6, -13, -3]]],
  ]
  let seed = 11
  const random = () => (seed = (seed * 16807) % 2147483647) / 2147483647
  const bright = new T.Color('#12dbe8')
  const middle = new T.Color('#0b86d0')
  const deep = new T.Color('#2450c4')
  const plain: (Link & { b: number })[] = main.filter((l) => l !== weakLink).map((l) => ({ ...l, b: -1 }))
  branches.forEach(([k, points], b) => {
    const from = at(k)
    chain([from.clone(), ...points.map((v) => vec(...(v as [number, number, number])).add(from))], 0.66)
      .slice(1)
      .forEach((l) => plain.push({ ...l, b }))
  })
  const links: Branch[] = plain.map((l) => {
    const f = clamp((l.p.y + l.p.x * 0.7 + 9) / 20 + (random() - 0.5) * 0.3)
    const c = f > 0.5 ? new T.Color().lerpColors(middle, bright, (f - 0.5) * 2) : new T.Color().lerpColors(deep, middle, f * 2)
    return { ...l, c, r: random(), bad: l.b >= 0 && ((l.i === 5 && l.b % 2 === 0) || (l.i === 8 && l.b === 3)) }
  })

  const mesh = new T.InstancedMesh(shape, metal(), links.length)
  mesh.frustumCulled = false
  const weakMat = metal({ color: '#ff6a00', emissive: '#ff5200', emissiveIntensity: 0.2, metalness: 0.1, clearcoat: 0.7, envMapIntensity: 0.7 })
  const weak = new T.Mesh(shape, weakMat)
  const good = new T.Mesh(shape, metal({ color: '#19d8e4', emissive: '#06b2c8', emissiveIntensity: 0.2 }))
  const glow = new T.PointLight('#ff6a10', 70, 9, 1.6)
  const ringMat = new T.MeshBasicMaterial({ color: '#eaffff', transparent: true, toneMapped: false })
  const ring = new T.Mesh(new T.TorusGeometry(2.7, 0.07, 16, 96), ringMat)
  scene.add(mesh, weak, good, glow, ring)

  const route = new T.CatmullRomCurve3(main.map((l) => l.p))
  const [M, Q, Q2, V, S, C] = [new T.Matrix4(), new T.Quaternion(), new T.Quaternion(), vec(), vec(), new T.Color()]
  const [hot, alarm, axis] = [new T.Color('#5ff4ff'), new T.Color('#ff8a1f'), vec(1, 0, 0)]

  const composer = new EffectComposer(renderer, new T.WebGLRenderTarget(innerWidth, innerHeight, { type: T.HalfFloatType, samples: 4 }))
  composer.addPass(new RenderPass(scene, camera))
  const bloom = new UnrealBloomPass(new T.Vector2(innerWidth / 2, innerHeight / 2), 0.2, 0.5, 1.4)
  composer.addPass(bloom)
  composer.addPass(new OutputPass())

  let quality = Math.min(devicePixelRatio, 1.75)
  let wide = true
  const size = () => {
    wide = innerWidth > 900
    renderer.setPixelRatio(quality)
    renderer.setSize(innerWidth, innerHeight, false)
    composer.setPixelRatio(quality)
    composer.setSize(innerWidth, innerHeight)
    camera.aspect = innerWidth / innerHeight
  }

  const look = { x: 0, y: 0, tx: 0, ty: 0 }
  const move = (e: PointerEvent) => {
    look.tx = e.clientX / innerWidth - 0.5
    look.ty = e.clientY / innerHeight - 0.5
  }

  function draw(p: number, time: number) {
    const intro = still ? 1 : smooth(0, 1.8, time)
    const grow = smooth(0.1, 1, p)
    const scan = smooth(1.15, 2.1, p)
    const fix = smooth(2.2, 2.95, p)
    const t = still ? 0 : time
    const live = scan > 0 && scan < 1
    look.x += (look.tx - look.x) * 0.06
    look.y += (look.ty - look.y) * 0.06

    route.getPointAt(clamp(scan, 0.001, 0.999), V)
    const head = V.clone()
    ring.visible = live
    if (live) {
      ring.position.copy(V)
      route.getTangentAt(clamp(scan, 0.001, 0.999), V)
      ring.quaternion.setFromUnitVectors(vec(0, 0, 1), V)
      ring.scale.setScalar(1 + Math.sin(t * 5) * 0.03)
      ringMat.opacity = Math.min(1, Math.sin(scan * Math.PI) * 3)
    }

    links.forEach((l, i) => {
      const order = l.b < 0 ? 0 : l.i / l.n
      const shown = l.b < 0 ? 1 : smooth(order * 0.75, order * 0.75 + 0.25, grow)
      V.copy(l.p)
      V.x += Math.sin(t * 0.8 + l.u * 5 + l.b) * 0.07
      V.y += Math.cos(t * 0.7 + l.u * 6) * 0.05
      if (l.b < 0) {
        V.addScaledVector(l.t, Math.sign(l.u - weakLink.u) * (1 - intro) * (6 + l.r * 8))
        V.z += (1 - intro) * (l.r - 0.5) * 6
      } else V.addScaledVector(l.t, (1 - shown) * -1.5)
      Q2.setFromAxisAngle(axis, Math.sin(t * 0.6 + i) * 0.05 + (1 - shown) * 2 + (1 - intro) * 2 * (l.r - 0.5))
      S.setScalar(Math.max(0.0001, l.s * shown * (l.b < 0 ? 1 : 1 - fix)))
      mesh.setMatrixAt(i, M.compose(V, Q.copy(l.q).multiply(Q2), S))
      C.copy(l.c)
      if (live) C.lerp(hot, Math.exp(-(V.distanceTo(head) ** 2) * 0.09) * 0.85)
      if (l.bad && scan > 0.12 + order * 0.7) C.copy(alarm)
      mesh.setColorAt(i, C)
    })
    mesh.instanceMatrix.needsUpdate = true
    if (mesh.instanceColor) mesh.instanceColor.needsUpdate = true

    // The weak link leaves and a sound one takes its place.
    const pulse = still ? 0 : Math.sin(t * 2.2) * 0.5 + 0.5
    weak.position.set(fix * (wide ? -2.1 : 0), fix * (wide ? -1.5 : 2.5) + Math.sin(t * 0.9) * 0.05, fix * 6)
    Q2.setFromAxisAngle(V.set(0.3, 1, 0.2).normalize(), fix * (1.9 + (still ? 0 : Math.sin(t * 0.5) * 0.25)))
    weak.quaternion.copy(weakLink.q).premultiply(Q2)
    weak.scale.setScalar(weakLink.s * mix(0.4, 1, intro) * mix(1, 0.92, fix))
    weakMat.emissiveIntensity = 0.12 + pulse * 0.2
    glow.position.copy(weak.position).add(V.set(0, -0.3, -1.1))
    glow.intensity = (9 + pulse * 12) * mix(1, 0.35, fix)
    const k = smooth(0.45, 1, fix)
    good.visible = k > 0
    good.position.set((1 - k) * 7, (1 - k) * 2, (1 - k) * 2)
    good.quaternion.copy(weakLink.q)
    good.scale.setScalar(Math.max(0.0001, weakLink.s * k))

    const far = wide ? 1 : 1.42
    const a = 0.18 + Math.sin(t * 0.17) * 0.08 + p * 0.16 + look.x * 0.3
    const e = 0.1 + grow * 0.12 - fix * 0.1 - look.y * 0.16
    const r = mix(mix(27, 48, grow), 31, fix) * far
    camera.position.set(Math.sin(a) * Math.cos(e) * r, Math.sin(e) * r, Math.cos(a) * Math.cos(e) * r)
    camera.lookAt(0, 0, 0)
    const [w, h] = [innerWidth, innerHeight]
    if (wide) camera.setViewOffset(w, h, -w * 0.215, 0, w, h)
    else camera.setViewOffset(w, h, 0, h * 0.21, w, h)
    camera.updateProjectionMatrix()
    fog.near = mix(30, 48, grow) * far
    fog.far = mix(62, 84, grow) * far
    composer.render()
  }

  const panels = [...story.querySelectorAll<HTMLElement>('.panel')]
  const recent = () => story.querySelector<HTMLElement>('.recent')
  const progress = () => clamp((scrollY - story.offsetTop) / Math.max(1, story.offsetHeight - innerHeight)) * 3
  const place = (p: number) => {
    const shown = [
      1 - smooth(0.28, 0.42, p),
      smooth(0.42, 0.56, p) * (1 - smooth(1.14, 1.24, p)),
      smooth(1.22, 1.36, p) * (1 - smooth(2.26, 2.38, p)),
      smooth(2.38, 2.56, p),
    ]
    // The last projects leave together with the first text.
    const tiles = recent()
    if (tiles) {
      tiles.style.opacity = String(shown[0])
      tiles.style.visibility = shown[0]! < 0.02 ? 'hidden' : 'visible'
    }
    panels.forEach((el, i) => {
      const o = shown[i] ?? 0
      el.style.opacity = String(o)
      el.style.visibility = o < 0.02 ? 'hidden' : 'visible'
      el.style.transform = `translateY(${clamp(p - [0, 0.85, 1.8, 3][i]!, -1, 1) * -34}px)`
    })
  }

  size()
  document.documentElement.classList.add('gl')
  addEventListener('resize', size)
  addEventListener('pointermove', move)
  let current = progress()
  let frame = 0
  let last = performance.now()
  let sum = 0
  let count = 0
  const start = last
  const tick = (now: number) => {
    frame = requestAnimationFrame(tick)
    const dt = now - last
    last = now
    if (scrollY > story.offsetTop + story.offsetHeight + 60) return
    // Slow graphics get fewer pixels instead of a slow page.
    if (dt < 400) {
      sum += dt
      if (++count === 45) {
        if (sum / count > 27) {
          if (quality > 0.7) {
            quality = Math.max(0.7, quality * 0.72)
            size()
          } else bloom.enabled = false
        }
        sum = count = 0
      }
    } else sum = count = 0
    current += (progress() - current) * (still ? 1 : 0.1)
    place(current)
    draw(current, (now - start) / 1000)
  }
  frame = requestAnimationFrame(tick)

  return () => {
    cancelAnimationFrame(frame)
    removeEventListener('resize', size)
    removeEventListener('pointermove', move)
    document.documentElement.classList.remove('gl')
    panels.forEach((el) => el.removeAttribute('style'))
    shape.dispose()
    pmrem.dispose()
    composer.dispose()
    renderer.dispose()
  }
}
