import * as spfPlugin from 'haraka-plugin-spf'
import { SPF } from 'haraka-plugin-spf'

const spf = new SPF()
const result: Promise<number> = spf.check_host('192.0.2.1', 'example.com', null)
const name: string = spf.result(spf.SPF_PASS)
const expanded: string = spf.expand_macros('%{d}')

const hooks: Array<(...args: any[]) => unknown> = [
  spfPlugin.register,
  spfPlugin.helo_spf,
  spfPlugin.hook_mail,
]

// @ts-expect-error check_host needs an IP and a domain
spf.check_host()

export { result, name, expanded, hooks }
