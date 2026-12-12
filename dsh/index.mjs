/**
 * DeepSeek Harness (dsh) Cordis skill provider for IP Forensics (`ipinfo`).
 * Zero external npm dependencies — uses only Node.js built-ins and registers
 * the bundled `skills/ipinfo` directory into `ctx.skills`.
 */

import { readFile } from 'node:fs/promises'
import { join, sep } from 'node:path'
import { fileURLToPath } from 'node:url'

/** Standard bundled skill precedence from `@deepseek-ai/dsh-skill`. */
const BUNDLED_SKILL_RANK = 600
const SKILL_NAMES = ['ipinfo']

/** Cordis plugin identity. */
export const name = 'skill-ip-forensics'
/** Required Cordis services (`@deepseek-ai/dsh-skill`). */
export const inject = ['skills']

/**
 * Minimal YAML frontmatter reader supporting single-line strings and block
 * scalars (`>`, `>-`, `|`, `|-`) without requiring an external YAML dependency.
 */
function parseSkill(raw, path) {
  const match = /^---\r?\n([\s\S]*?)\r?\n---(?:\r?\n|$)/u.exec(raw)
  if (!match || match[1] === undefined) {
    throw new Error(`skill-ip-forensics: ${path} has no YAML frontmatter`)
  }
  const lines = match[1].split(/\r?\n/u)
  const fields = {}
  let i = 0
  while (i < lines.length) {
    const line = lines[i]
    const kv = /^([A-Za-z0-9_-]+)\s*:\s*(.*)$/u.exec(line)
    if (!kv) {
      i += 1
      continue
    }
    const key = kv[1]
    const rest = kv[2].trim()
    if (/^[>|][+-]?$/u.test(rest)) {
      const folded = rest.startsWith('>')
      const block = []
      i += 1
      while (i < lines.length && (/^\s+/u.test(lines[i]) || lines[i].trim() === '')) {
        block.push(lines[i].trim())
        i += 1
      }
      fields[key] = (folded ? block.filter(Boolean).join(' ') : block.join('\n')).trim()
    } else {
      fields[key] = rest.replace(/^(['"])([\s\S]*)\1$/u, '$2').trim()
      i += 1
    }
  }
  const description = fields.description
  if (typeof description !== 'string' || description.length === 0) {
    throw new Error(`skill-ip-forensics: ${path} has no description`)
  }
  return {
    description,
    content: raw.slice(match[0].length).trim(),
  }
}

function persistentReadFailure(error) {
  const code = error && typeof error === 'object' && 'code' in error ? error.code : undefined
  return code === 'ENOENT' || code === 'ENOTDIR'
}

/**
 * Register the bundled `ipinfo` skill provider with `ctx.skills`.
 * @param {any} ctx Cordis context carrying `ctx.skills`.
 */
export function apply(ctx) {
  const skillsRoot = fileURLToPath(new URL('../skills/', import.meta.url))
  const reportedFailures = new Map()

  function failed(skillName, error, persistent) {
    const failure = String(error)
    if (reportedFailures.get(skillName) !== failure) {
      reportedFailures.set(skillName, failure)
      ctx.logger?.warn?.(`skill-ip-forensics: skill "${skillName}" is unavailable: ${failure}`)
    }
    return { kind: 'failed', error, persistent }
  }

  async function readSkill(skillName, signal) {
    const filePath = join(skillsRoot, skillName, 'SKILL.md')
    let raw
    try {
      raw = await readFile(filePath, { encoding: 'utf8', signal })
    } catch (error) {
      if (signal?.aborted === true) throw error
      return failed(skillName, error, persistentReadFailure(error))
    }
    try {
      const parsed = parseSkill(raw, filePath)
      reportedFailures.delete(skillName)
      return { kind: 'loaded', ...parsed }
    } catch (error) {
      return failed(skillName, error, true)
    }
  }

  ctx.skills.registerProvider(control => ({
    name: 'ip-forensics',
    async list(options = {}) {
      const reads = await Promise.all(
        SKILL_NAMES.map(async skillName => ({
          skillName,
          read: await readSkill(skillName, options.signal),
        })),
      )
      const candidates = []
      for (const { skillName, read } of reads) {
        if (read.kind === 'failed') continue
        const directory = join(skillsRoot, skillName)
        const filePath = join(directory, 'SKILL.md')
        candidates.push({
          name: skillName,
          path: filePath,
          description: read.description,
          invocation: { modelInvocable: true, userInvocable: true },
          provider: 'ip-forensics',
          source: 'bundled',
          rank: BUNDLED_SKILL_RANK,
          resourceBase: { kind: 'directory', path: directory.split(sep).join('/') },
          locator: filePath,
        })
      }
      return {
        candidates,
        complete: reads.every(({ read }) => read.kind === 'loaded' || read.persistent),
      }
    },
    async get(candidate, options = {}) {
      const { rank: _rank, locator: _locator, ...summary } = candidate
      const read = await readSkill(candidate.name, options.signal)
      if (read.kind === 'failed') {
        if (!read.persistent) throw read.error
        control.invalidate()
        return undefined
      }
      return { ...summary, content: read.content }
    },
  }))
}
