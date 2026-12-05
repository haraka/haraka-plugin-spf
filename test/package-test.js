import assert from 'node:assert/strict'
import { createRequire } from 'node:module'
import { describe, it } from 'node:test'

const require = createRequire(import.meta.url)

describe('package entry', () => {
  it('import() exposes the plugin', async () => {
    const plugin = await import('haraka-plugin-spf')
    assert.equal(typeof plugin.register, 'function')
    assert.equal(typeof plugin.hook_mail, 'function')
    assert.equal(typeof plugin.SPF, 'function')
  })

  it('require() returns the same module, as plugin loaders do', async () => {
    const plugin = require('haraka-plugin-spf')
    const esm = await import('haraka-plugin-spf')
    assert.equal(plugin.hook_mail, esm.hook_mail)
  })

  it('rejects deep imports', async () => {
    await assert.rejects(import('haraka-plugin-spf/lib/spf.js'), {
      code: 'ERR_PACKAGE_PATH_NOT_EXPORTED',
    })
  })
})
