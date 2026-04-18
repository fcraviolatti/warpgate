<script lang="ts">
  import { onMount, onDestroy } from 'svelte'

  export let sessionId: string

  let remainingSecs: number | null = null
  let isWarning = false
  let isTerminated = false
  let ws: WebSocket | null = null

  onMount(() => {
    const protocol = location.protocol === 'https:' ? 'wss:' : 'ws:'
    const url = `${protocol}//${location.host}/@warpgate/admin/api/sessions/${sessionId}/vault-events`
    ws = new WebSocket(url)

    ws.addEventListener('message', (event: MessageEvent) => {
      let msg: Record<string, unknown>
      try {
        msg = JSON.parse(event.data as string)
      } catch {
        return
      }

      if (msg.type === 'session_tick') {
        remainingSecs = msg.remaining_secs as number
      } else if (msg.type === 'session_warning') {
        remainingSecs = msg.remaining_secs as number
        isWarning = true
      } else if (msg.type === 'session_terminated') {
        isTerminated = true
        remainingSecs = 0
        ws?.close()
      } else if (msg.type === 'not_available') {
        // No Vault session manager active for this session
        ws?.close()
        ws = null
      }
    })

    ws.addEventListener('error', () => {
      ws = null
    })
  })

  onDestroy(() => {
    ws?.close()
    ws = null
  })

  function formatTime(secs: number): string {
    const m = Math.floor(secs / 60).toString().padStart(2, '0')
    const s = (secs % 60).toString().padStart(2, '0')
    return `${m}:${s}`
  }
</script>

{#if remainingSecs !== null}
  <div class="session-lifetime-banner" class:warning={isWarning} class:terminated={isTerminated}>
    {#if isTerminated}
      <span class="icon">✖</span>
      <span>Session terminated: certificate expired</span>
    {:else if isWarning}
      <span class="icon">⚠</span>
      <span>Session expiring in <strong>{formatTime(remainingSecs)}</strong></span>
    {:else}
      <span class="icon">🔒</span>
      <span>Session active — expires in <strong>{formatTime(remainingSecs)}</strong></span>
    {/if}
  </div>
{/if}

<style>
  .session-lifetime-banner {
    position: fixed;
    top: 0;
    left: 0;
    right: 0;
    z-index: 1000;
    display: flex;
    align-items: center;
    gap: 8px;
    padding: 6px 16px;
    font-size: 13px;
    background: #1e293b;
    color: #94a3b8;
    border-bottom: 1px solid #334155;
    transition: background 0.3s, color 0.3s;
  }

  .session-lifetime-banner.warning {
    background: #422006;
    color: #fbbf24;
    border-bottom-color: #92400e;
  }

  .session-lifetime-banner.terminated {
    background: #450a0a;
    color: #f87171;
    border-bottom-color: #7f1d1d;
  }
</style>
