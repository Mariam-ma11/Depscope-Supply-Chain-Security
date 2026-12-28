import { useEffect, useRef } from 'react'
import type { CubeEvents, CubeState, startCube } from './cube'

/** Draws the cube in the element around it. Without 3D graphics the page works without it. */
export function Cube({ state, ...events }: { state: CubeState } & CubeEvents) {
  const canvas = useRef<HTMLCanvasElement>(null)
  const cube = useRef<ReturnType<typeof startCube> | null>(null)
  const now = useRef({ state, events })
  now.current = { state, events }
  useEffect(() => {
    let gone = false
    import('./cube')
      .then(({ startCube }) => {
        if (gone || !canvas.current) return
        cube.current = startCube(canvas.current, now.current.state, {
          onCatch: () => now.current.events.onCatch?.(),
          onPick: (n) => now.current.events.onPick?.(n),
          onHover: (n, x, y) => now.current.events.onHover?.(n, x, y),
        })
      })
      .catch(() => {})
    return () => {
      gone = true
      cube.current?.stop()
      cube.current = null
    }
  }, [])
  const key = state.mode + state.steps.join()
  useEffect(() => cube.current?.set(now.current.state), [key])
  return <canvas ref={canvas} aria-hidden="true" />
}
