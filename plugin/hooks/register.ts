import type { EngineInterface, PluginOptions, Register } from 'claude-code'

type CheckEvent = 'UserPromptSubmit' | 'SlashCommand' | 'PreToolUse' | 'PostToolUse' | 'Attachment' | 'Media'
type Verdict = {
  action: 'allow' | 'mask' | 'block'
  masked_content: string | null
  findings: { type: string; count: number }[]
  log_only?: boolean
}
type Block = { type: string; text?: unknown; content?: unknown }

const WITHHELD = '[Withheld by ProPHIbit: this content could not be checked for PHI.]'
const NO_MEDIA = '[Withheld by ProPHIbit: images and documents cannot be checked for PHI yet.]'

// Needed to set up or turn off the plugin while the server can't be reached.
const SETUP_COMMANDS = new Set(['plugin', 'reload-plugins', 'config', 'model', 'permissions', 'mcp'])

// Text Claude Code writes itself. Masking a folder path or tool name here would break file access.
// CLAUDE.md arrives as session_context and is checked, as is any row not named here.
const ENGINE_ROWS = new Set([
  'agent_listing_delta', 'date', 'deferred_tools_delta', 'environment', 'model', 'remote_session_change',
  'skill_listing', 'total_tokens_reminder',
])

// Raw PHI goes to this address, so plain http is accepted only for this PC.
function checkUrl(value: unknown): string {
  const url = new URL(String(value))
  const isLocal = ['localhost', '127.0.0.1', '[::1]'].includes(url.hostname)
  if (url.protocol !== 'https:' && !(url.protocol === 'http:' && isLocal)) throw new Error('the server URL must use https')
  return `${url.href.replace(/\/+$/, '')}/v1/check`
}

// Log-only mode is set on the server. The last answer is kept for when the server can't be reached:
// content then passes unlogged. A server that never answered, or last said to enforce, means block.
const LOG_ONLY = 'logOnly'
const isLogOnly = async ($: EngineInterface) => {
  try {
    return (await $.store.get(LOG_ONLY)) === true
  } catch {
    return false
  }
}

// True when the caller may let the content through although it could not be checked.
async function passUnchecked($: EngineInterface, error: unknown): Promise<boolean> {
  if (!(await isLogOnly($))) return false
  $.ui.toast(`ProPHIbit did not log this: ${error instanceof Error ? error.message : 'unknown error'}`)
  return true
}

// Throws when the server can't give a verdict. Every caller then blocks or withholds, unless in log-only mode.
async function check($: EngineInterface, options: PluginOptions, event: CheckEvent, content: string, toolName?: string): Promise<Verdict> {
  if (!options.server_url || !options.api_token) throw new Error('the server URL or access token is not set')
  const [session, info, machine] = await Promise.all([$.session.id(), $.session.info(), $.env.get('COMPUTERNAME')])
  const response = await $.http.fetch(checkUrl(options.server_url), {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${String(options.api_token)}` },
    body: JSON.stringify({
      event, content, tool_name: toolName, session_id: session, prompt_id: info.promptId, machine,
    }),
    timeoutMs: 20_000,
    redirect: 'manual',
  })
  if (response.status === 401) throw new Error('the access token was refused')
  if (response.status === 413) throw new Error('the content is too long to check')
  if (response.status !== 200) throw new Error(`the server answered ${response.status}`)

  const verdict = JSON.parse(response.text) as Verdict
  const isUsable = verdict.action === 'allow' || verdict.action === 'block'
    || (verdict.action === 'mask' && typeof verdict.masked_content === 'string')
  if (!isUsable) throw new Error('the server gave an answer this plugin does not understand')
  const logOnly = verdict.log_only === true
  if ((await isLogOnly($)) !== logOnly) await $.store.set(LOG_ONLY, logOnly)
  return verdict
}

async function mask($: EngineInterface, options: PluginOptions, event: CheckEvent, text: string, toolName?: string): Promise<string> {
  if (!text.trim()) return text
  let verdict: Verdict
  try {
    verdict = await check($, options, event, text, toolName)
  } catch (error) {
    if (await passUnchecked($, error)) return text
    throw error
  }
  if (verdict.action === 'allow') return text
  if (verdict.action === 'block') throw new Error('the server blocked this content')
  $.ui.toast(`ProPHIbit masked ${verdict.findings.map(f => `${f.type} (${f.count})`).join(', ')}`)
  return verdict.masked_content!
}

// Records an image or document by a description, never its name or bytes. True when it may pass.
async function allowMedia($: EngineInterface, options: PluginOptions, types: readonly string[], toolName?: string): Promise<boolean> {
  try {
    return (await check($, options, 'Media', `Not checked: ${types.join(', ')}`, toolName)).action === 'allow'
  } catch (error) {
    return passUnchecked($, error)
  }
}

const reason = (error: unknown) =>
  `ProPHIbit blocked this because it could not be checked: ${error instanceof Error ? error.message : 'unknown error'}.`

async function maskBlocks($: EngineInterface, options: PluginOptions, blocks: readonly Block[], event: CheckEvent, name?: string): Promise<Block[]> {
  const masked: Block[] = []
  for (const block of blocks) {
    if (block.type === 'text' && typeof block.text === 'string') {
      masked.push({ ...block, text: await mask($, options, event, block.text, name) })
    } else if (block.type === 'image' || block.type === 'document') {
      masked.push((await allowMedia($, options, [block.type], name)) ? block : { type: 'text', text: NO_MEDIA })
    } else if (block.type === 'tool_result' && typeof block.content === 'string') {
      masked.push({ ...block, content: await mask($, options, event, block.content, name) })
    } else if (block.type === 'tool_result' && Array.isArray(block.content)) {
      masked.push({ ...block, content: await maskBlocks($, options, block.content as Block[], event, name) })
    } else {
      masked.push(block)
    }
  }
  return masked
}

const withhold = (blocks: readonly Block[]): Block[] =>
  blocks.map(block => (block.type === 'tool_result' ? { ...block, content: WITHHELD } : { type: 'text', text: WITHHELD }))

export const register: Register = (on, options) => {
  // The standard hook in hooks.json runs beneath this one and blocks every prompt unless this names
  // its session. That covers older Claude Code versions and a module that did not load. The ID keeps
  // another Claude started from this session, which inherits the variable, from passing as protected.
  on('prompt.submit', async ($, e, next) => {
    await $.env.set('PROPHIBIT_SESSION', await $.session.id())
    // Slash commands were masked at command.run. Hidden prompts that start a turn take no rewrite
    // here, so their row is masked at session.append instead.
    if (e.command || (e.isMeta && !e.turnId)) return next(e)
    if (e.attachments?.length && !(await allowMedia($, options, e.attachments.map(a => a.type)))) return { drop: 'ProPHIbit blocked this: images and documents cannot be checked for PHI yet.' }
    let text: string
    try {
      text = await mask($, options, 'UserPromptSubmit', e.text)
    } catch (error) {
      return { drop: reason(error) }
    }
    return next({ ...e, text })
  }).catch(async ($, e, next) => (next.called || (await isLogOnly($)) ? next(e) : { drop: 'ProPHIbit blocked this: its check failed.' }))

  on('command.run', async ($, e, next) => {
    if (!e.args.trim() || SETUP_COMMANDS.has(e.command)) return next(e)
    let args: string
    try {
      args = await mask($, options, 'SlashCommand', e.args, `/${e.command}`)
    } catch (error) {
      return { text: reason(error) }
    }
    return next({ ...e, args })
  }).catch(async ($, e, next) => (next.called || (await isLogOnly($)) ? next(e) : { text: 'ProPHIbit blocked this: its check failed.' }))

  // Claude sees placeholders such as <PERSON>. Writing one back would destroy the real value.
  on('tool.call', { tool: ['Write', 'Edit', 'NotebookEdit', 'Bash', 'PowerShell'] }, async ($, e, next) => {
    const { content, new_string, new_source, command } = e as unknown as Record<string, unknown>
    try {
      const verdict = await check($, options, 'PreToolUse', JSON.stringify({ content, new_string, new_source, command }), e.tool)
      if (verdict.action !== 'allow') {
        return {
          deny: 'ProPHIbit stopped this call: it contains a masking placeholder such as <PERSON>, which would overwrite the real value. '
            + 'Change only text without placeholders, or ask the user to make this edit.',
        }
      }
    } catch (error) {
      if (!(await passUnchecked($, error))) return { deny: reason(error) }
    }
    return next(e)
  }).catch(async ($, e, next) => (next.called || (await isLogOnly($)) ? next(e) : { deny: 'ProPHIbit blocked this: its check failed.' }))

  // Everything that joins the conversation without being typed: tool results and errors, @ files,
  // CLAUDE.md, hook output and messages from other sessions. A row can't be refused, only rewritten.
  on('session.append', { door: ['prompt', 'command', 'tool-result', 'tool-message', 'attachment', 'hook-context', 'delivery'] },
    async ($, e, next) => {
      if (e.door === 'prompt' && !e.message.isMeta) return next(e) // masked at prompt.submit
      if (e.door === 'attachment' && ENGINE_ROWS.has(e.message.name ?? '')) return next(e)
      const isTool = e.door === 'tool-result' || e.door === 'tool-message'
      const name = isTool ? (e.origin as { tool?: string }).tool : `${e.door}:${e.message.name ?? ''}`
      const blocks = e.message.content as unknown as Block[]
      let content: Block[]
      try {
        content = await maskBlocks($, options, blocks, isTool ? 'PostToolUse' : 'Attachment', name)
      } catch {
        content = withhold(blocks)
      }
      return next({ ...e, message: { ...e.message, content: content as unknown as typeof e.message.content } })
    }).catch(async ($, e, next) => {
      if (next.called || (await isLogOnly($))) return next(e)
      const content = withhold(e.message.content as unknown as Block[])
      return next({ ...e, message: { ...e.message, content: content as unknown as typeof e.message.content } })
    })
}
