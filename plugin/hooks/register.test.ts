// Run with: claude plugin test plugin
import { expect, test } from 'claude-code/testing'

type Setup = { action: 'allow' | 'mask' | 'block'; canOverride?: boolean; answer?: string; overrideStatus?: number }

// Stands in for Claude Code, the ProPHIbit server and the person. `seen` is what each of them was given.
function world(on: any, { action, canOverride = true, answer, overrideStatus = 204 }: Setup) {
  const seen = { prompts: [] as string[], asked: [] as string[], overrides: [] as string[], tools: [] as string[], filled: [] as string[], rows: [] as unknown[] }
  const store = new Map<string, unknown>()
  on('session.id', () => ({ value: 'session-1' }))
  on('session.info', () => ({ value: { promptId: 'prompt-1' } }))
  on('env.get', () => ({ value: 'PC' }))
  on('env.set', () => ({ value: undefined }))
  on('store.get', (_: unknown, e: any) => ({ value: store.get(e.key) }))
  on('store.set', (_: unknown, e: any) => { store.set(e.key, e.value); return { value: undefined } })
  on('ui.toast', () => ({ value: undefined }))
  on('prompt.fill', (_: unknown, e: any) => { seen.filled.push(e.text); return { isFilled: true, text: e.text, cursor: 0 } })
  on('http.fetch', (_: unknown, e: any) => {
    const body = JSON.parse(e.body ?? e.init?.body)
    if (String(e.url).endsWith('/v1/override')) {
      seen.overrides.push(body.check_id)
      return { value: { status: overrideStatus, headers: {}, text: '' } }
    }
    const verdict = { check_id: 'check-1', action, masked_content: action === 'mask' ? 'Patient <PERSON>' : null, findings: action === 'mask' ? [{ type: 'PERSON', count: 1 }] : [], can_override: canOverride, log_only: false }
    return { value: { status: 200, headers: {}, text: JSON.stringify(verdict) } }
  })
  on('tool.call', (_: unknown, e: any) => {
    if (e.tool !== 'AskUserQuestion') { seen.tools.push(e.tool); return { result: {} } }
    const question = e.questions[0].question
    seen.asked.push(question)
    return answer === undefined ? { deny: 'closed' } : { result: { questions: e.questions, answers: { [question]: answer } } }
  })
  on('prompt.submit', (_: unknown, e: any) => { seen.prompts.push(e.text); return { text: e.text } })
  on('session.append', (_: unknown, e: any, next: any) => { seen.rows.push(e.message.content); return next(e) })
  return seen
}
const options = { options: { server_url: 'http://127.0.0.1:5080', api_token: 'test' } } as const
const typed = { text: 'Patient John Smith', origin: { kind: 'composer' }, wait: false } as const

const original = 'Patient John Smith', masked = 'Patient <PERSON>'
const image = { ...typed, attachments: [{ type: 'image' }] }
const write = { tool: 'Write', file_path: '/a.txt', content: masked }

// Runs one prompt or tool call and returns what happened.
function run(name: string, setup: Setup, act: ($: any) => Promise<any>, verify: (seen: ReturnType<typeof world>, result: any) => void) {
  test(name, options, async ($: any, on: any) => {
    const seen = world(on, setup)
    verify(seen, await act($))
  })
}
const submit = (e: any) => ($: any) => $.prompt.submit(e)

run('Override sends the original and records it', { action: 'mask', answer: 'Override' }, submit(typed), seen => {
  expect(seen.prompts).toEqual([original])
  expect(seen.overrides).toEqual(['check-1'])
})
run('Send masked sends the masked text', { action: 'mask', answer: 'Send masked' }, submit(typed), seen => {
  expect(seen.prompts).toEqual([masked])
  expect(seen.overrides).toEqual([])
})
run('closing the question sends the masked text', { action: 'mask' }, submit(typed), seen => {
  expect(seen.prompts).toEqual([masked])
  expect(seen.overrides).toEqual([])
})
run('a typed answer is not an override', { action: 'mask', answer: 'yes, override' }, submit(typed), seen => expect(seen.prompts).toEqual([masked]))
run('Don\'t send keeps the prompt to edit', { action: 'mask', answer: 'Don\'t send' }, submit(typed), (seen, result) => {
  expect(seen.prompts).toEqual([])
  expect(seen.filled).toEqual([original])
  expect(result.drop).toBe('Not sent.')
})
run('an override the server can\'t record is not sent', { action: 'mask', answer: 'Override', overrideStatus: 500 }, submit(typed), (seen, result) => {
  expect(seen.prompts).toEqual([])
  expect(result.drop).toMatch(/could not be recorded/)
})
run('nothing is asked when the server does not allow overrides', { action: 'mask', canOverride: false, answer: 'Override' }, submit(typed), seen => {
  expect(seen.asked).toEqual([])
  expect(seen.prompts).toEqual([masked])
})
run('nothing is asked about a message from another session', { action: 'mask', answer: 'Override' }, submit({ ...typed, origin: { kind: 'peer' } }), seen => {
  expect(seen.asked).toEqual([])
  expect(seen.prompts).toEqual([masked])
})
run('nothing is asked when nothing was found', { action: 'allow' }, submit(typed), seen => {
  expect(seen.asked).toEqual([])
  expect(seen.prompts).toEqual([original])
})
run('an image is sent after Override', { action: 'block', answer: 'Override' }, submit({ ...image, text: '' }), seen => {
  expect(seen.prompts).toHaveLength(1)
  expect(seen.overrides).toEqual(['check-1'])
})
run('an image is blocked otherwise', { action: 'block' }, submit({ ...image, text: '' }), (seen, result) => {
  expect(seen.prompts).toEqual([])
  expect(result.drop).toMatch(/images and documents/)
})
run('a placeholder write runs after Override', { action: 'block', answer: 'Override' }, $ => $.tool.call(write), seen => {
  expect(seen.tools).toEqual(['Write'])
  expect(seen.overrides).toEqual(['check-1'])
})
run('a placeholder write is blocked otherwise', { action: 'block', answer: 'Keep blocked' }, $ => $.tool.call(write), seen => {
  expect(seen.tools).toEqual([])
  expect(seen.overrides).toEqual([])
})
run('a tool result is masked without asking', { action: 'mask', answer: 'Override' }, $ => $.session.append({
  door: 'tool-result', origin: { kind: 'tool', tool: 'Bash' }, uuid: 'row-1',
  message: { type: 'user', content: [{ type: 'tool_result', tool_use_id: 't1', content: original }] },
}), seen => {
  expect(seen.asked).toEqual([])
  expect(JSON.stringify(seen.rows)).toContain(masked)
  expect(JSON.stringify(seen.rows)).not.toContain(original)
})
