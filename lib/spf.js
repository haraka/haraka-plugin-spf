import dns from 'node:dns/promises'
import net from 'node:net'

import ipaddr from 'ipaddr.js'
import * as net_utils from '@haraka/net-utils'

// terms that cost a DNS lookup against the RFC 7208 §4.6.4 limit
const DNS_TERMS = new Set(['a', 'mx', 'ptr', 'include', 'exists', 'redirect'])

/**
 * @typedef {object} Target
 * @property {string} [domain] the domain-spec, when the term names one
 * @property {string} [cidr4] RFC 7208 §5.6 ip4-cidr-length
 * @property {string} [cidr6] RFC 7208 §5.6 ip6-cidr-length
 */

/**
 * Splits a term's unexpanded `:domain-spec` and dual-cidr-length (`/24`, `//64`, `/24//64`).
 * @param {string | null | undefined} args
 * @returns {Target | null} null when args is malformed
 */
function parse_target(args) {
  const m = /^(?::([^/ ]+))?(?:\/(\d+))?(?:\/\/(\d+))?$/.exec(args ?? '')
  if (!m) return null
  return { domain: m[1], cidr4: m[2], cidr6: m[3] }
}

export class SPF {
  /**
   * @param {number} [count] DNS lookups already spent, when recursing
   * @param {Record<string, boolean | number>} [been_there] domains already evaluated
   * @param {number} [void_count] void lookups already seen
   */
  constructor(count, been_there, void_count) {
    // For macro expansion
    // This should be set before check_host() is called
    this.helo = 'unknown'
    this.spf_record = ''

    // Store any matching include record for analysis
    this.spf_record_include_match = {}

    // RFC 7208 §4.6.4
    // Limit the number of mechanisms/modifiers that require DNS lookups to complete.
    this.count = 0

    // If we have recursed we are supplied the count
    if (count) this.count = count

    // Prevent circular references, this isn't covered in the RFC
    this.been_there = {}
    if (been_there) this.been_there = been_there

    // RFC 7208 §4.6.4: a "void lookup" is a DNS query returning rcode 0
    // with no answers or rcode 3 (NXDOMAIN). The default ceiling is two;
    // a third void produces PermError.
    this.void_count = 0
    if (void_count) this.void_count = void_count

    // RFC 7208 §4.6.4
    this.LIMIT = 10
    this.VOID_LIMIT = 2

    // Per-call DNS timeout in ms. The outer plugin hook timer bounds
    // the whole evaluation; this bounds each individual DNS query so a
    // single slow/black-holed resolver can't burn the entire hook
    // budget on one mechanism. Set to 0 to disable.
    this.dns_timeout_ms = 30000

    // Constants
    this.SPF_NONE = 1
    this.SPF_PASS = 2
    this.SPF_FAIL = 3
    this.SPF_SOFTFAIL = 4
    this.SPF_NEUTRAL = 5
    this.SPF_TEMPERROR = 6
    this.SPF_PERMERROR = 7

    this.mech_ip4 = this.mech_ip
    this.mech_ip6 = this.mech_ip

    // Used for tests only
    this._found_mx_addrs = []

    // DNS resolver. Defaults to node:dns/promises; tests inject a
    // resolver pointed at haraka-test-fixtures' fake DNS server so the
    // real node:dns path is exercised without hitting the public DNS.
    this.resolver = dns
  }

  const_translate(value) {
    const t = {}
    for (const k in this) {
      if (typeof this[k] === 'number') {
        t[this[k]] = k.toUpperCase()
      }
    }
    if (t[value]) return t[value]
    return 'UNKNOWN'
  }

  /**
   * @param {number} value an SPF_* result
   * @returns {string} its name, e.g. 'Pass'
   */
  result(value) {
    switch (value) {
      case this.SPF_NONE:
        return 'None'
      case this.SPF_PASS:
        return 'Pass'
      case this.SPF_FAIL:
        return 'Fail'
      case this.SPF_SOFTFAIL:
        return 'SoftFail'
      case this.SPF_NEUTRAL:
        return 'Neutral'
      case this.SPF_TEMPERROR:
        return 'TempError'
      case this.SPF_PERMERROR:
        return 'PermError'
      default:
        return `Unknown (${value})`
    }
  }

  return_const(qualifier) {
    switch (qualifier) {
      case '+':
        return this.SPF_PASS
      case '-':
        return this.SPF_FAIL
      case '~':
        return this.SPF_SOFTFAIL
      case '?':
        return this.SPF_NEUTRAL
      default:
        return this.SPF_PERMERROR
    }
  }

  /** @param {string} str */
  expand_macros(str) {
    const macro = /%{([slodipvh])((?:(?:\d+)?r?)?)?([-.+,/_=])?}/gi
    let match
    while ((match = macro.exec(str))) {
      // match[1] = macro-letter
      // match[2] = transformers
      // match[3] = delimiter
      if (!match[3]) match[3] = '.'
      let strip = /(\d+)/.exec(match[2])
      if (strip) strip = strip[1]

      const reverse = `${match[2]}`.indexOf('r') !== -1
      let replace
      let kind
      switch (match[1]) {
        case 's': // sender
          replace = this.mail_from
          break
        case 'l': // local-part of sender
          replace = this.mail_from.split('@')[0]
          break
        case 'o': // domain of sender
          replace = this.mail_from.split('@')[1]
          break
        case 'd': // domain
          replace = this.domain
          break
        case 'i': // IP
          replace = this.ip
          break
        case 'p': // validated domain name of IP (RFC 7208 §7.3)
          // Set by the plugin from the fcrdns plugin's validated-PTR
          // list. RFC §7.3 says "do not use" — kept for completeness.
          replace = this.p_name || 'unknown'
          break
        case 'v': // IP version
          try {
            if (this.ip_ver === 'ipv4') kind = 'in-addr'
            if (this.ip_ver === 'ipv6') kind = 'ip6'
            replace = kind
          } catch {}
          break
        case 'h': // EHLO/HELO domain
          replace = this.helo
          break
      }
      // Process any transformers
      if (replace) {
        if (reverse || strip) {
          replace = replace.split(match[3])
          if (strip) {
            strip = strip > replace.length ? replace.length : strip
            replace = replace.slice(0, strip)
          }
          if (reverse) replace = replace.reverse()
          replace = replace.join('.')
        }
        str = str.replace(match[0], replace)
      }
    }
    // Process any other expansions
    return str.replace(/%_/g, ' ').replace(/%-/g, '%20').replace(/%%/g, '%')
  }

  /** @param {string} str */
  log_debug(str) {
    console.error(str)
  }

  // RFC 7208 §4.6.4 void lookup: rcode 0 with no answers or rcode 3.
  // node:dns surfaces both as ENODATA/ENOTFOUND-family error codes.
  _is_void_err(err) {
    return (
      err &&
      (err.code === dns.NOTFOUND ||
        err.code === dns.NODATA ||
        err.code === dns.NXDOMAIN)
    )
  }

  // Bound an individual DNS-producing promise. On timeout, reject with
  // a code that the existing catch blocks route to TempError.
  _withTimeout(promise, label) {
    if (!this.dns_timeout_ms) return promise
    let timer
    const timeout = new Promise((_, reject) => {
      timer = setTimeout(() => {
        const e = new Error(
          `SPF DNS timeout (${label}) after ${this.dns_timeout_ms}ms`,
        )
        e.code = 'ETIMEOUT'
        reject(e)
      }, this.dns_timeout_ms)
      timer.unref?.()
    })
    return Promise.race([promise, timeout]).finally(() => clearTimeout(timer))
  }

  /**
   * RFC 7208 §5.6: `:address` with an optional single prefix length.
   * @param {string} ip the term's text after its name
   * @param {'ip4' | 'ip6'} [mech] when given, the address must be of its family
   */
  valid_ip(ip, mech) {
    const ip_split = /^:([^/ ]+)(?:\/(\d+))?$/.exec(ip)
    if (!ip_split) {
      this.log_debug(`invalid IP address: ${ip}`)
      return false
    }
    const [, addr, len] = ip_split
    const v4 = net.isIPv4(addr)
    if (!v4 && !net.isIPv6(addr)) {
      this.log_debug(`invalid IP address: ${addr}`)
      return false
    }
    if (mech && (mech === 'ip4') !== v4) {
      this.log_debug(`${mech} with a different family: ${addr}`)
      return false
    }
    if (len !== undefined && Number(len) > (v4 ? 32 : 128)) {
      this.log_debug(`invalid CIDR length: ${ip}`)
      return false
    }
    return true
  }

  /**
   * RFC 7208 §4: evaluates domain's SPF policy for ip.
   * @param {string} ip
   * @param {string} domain
   * @param {string | null} [mail_from] defaults to postmaster@domain
   * @returns {Promise<number>} an SPF_* result
   */
  async check_host(ip, domain, mail_from) {
    domain = domain.toLowerCase()
    mail_from = mail_from ? mail_from.toLowerCase() : `postmaster@${domain}`
    this.ipaddr = ipaddr.parse(ip)
    this.ip_ver = this.ipaddr.kind()
    if (this.ip_ver === 'ipv6') {
      this.ip = this.ipaddr.toString()
    } else {
      this.ip = ip
    }
    this.domain = domain
    this.mail_from = mail_from

    this.log_debug(`ip=${ip} domain=${domain} mail_from=${mail_from}`)

    const mech_array = []
    const mod_array = []

    // Get the SPF record for domain
    let txt_rrs
    try {
      txt_rrs = await this._withTimeout(
        this.resolver.resolveTxt(domain),
        `resolveTxt ${domain}`,
      )
    } catch (err) {
      this.log_debug(`error looking up TXT record: ${err.message}`)
      if (this._is_void_err(err)) {
        this.void_count++
        return this.SPF_NONE
      }
      return this.SPF_TEMPERROR
    }

    let spf_record
    let match
    for (let txt_rr of txt_rrs) {
      // txt_rr might be an array, so handle that case
      if (Array.isArray(txt_rr)) {
        txt_rr = txt_rr.join('')
      }

      match = /^(v=spf1(?:$|\s.+$))/i.exec(txt_rr)
      if (!match) {
        this.log_debug(`discarding TXT record: ${txt_rr}`)
        continue
      }

      if (!spf_record) {
        this.log_debug(`found SPF record for domain ${domain}: ${match[1]}`)
        spf_record = match[1].replace(/\s+/, ' ').toLowerCase()
      } else {
        this.log_debug(
          `found additional SPF record for domain ${domain}: ${match[1]}`,
        )
        return this.SPF_PERMERROR
      }
    }

    if (!spf_record) return this.SPF_NONE // No SPF record?

    // Store the SPF record used in the object
    this.spf_record = spf_record

    // Validate SPF record and build call chain
    const mech_regexp1 = /^([-+~?])?(all|a|mx|ptr)$/
    const mech_regexp2 =
      /^([-+~?])?(a|mx|ptr|ip4|ip6|include|exists)((?::[^/ ]+)?(?:\/\d+)?(?:\/\/\d+)?)$/
    const mod_regexp = /^([^ =]+)=([a-z0-9:/._-]+)$/
    const split = spf_record.split(' ')

    for (const mechanism of split) {
      if (!mechanism) continue // Skip blanks

      const obj = {}
      if (
        (match = mech_regexp1.exec(mechanism) || mech_regexp2.exec(mechanism))
      ) {
        // match:  1=qualifier, 2=mechanism, 3=optional args
        if (!match[1]) match[1] = '+'
        this.log_debug(`found mechanism: ${match}`)

        const needs_target = ['ip4', 'ip6', 'include', 'exists']
        if (needs_target.includes(match[2]) && !match[3]?.startsWith(':')) {
          this.log_debug(`syntax error: ${mechanism}`)
          return this.SPF_PERMERROR
        }
        if (match[2] === 'ip4' || match[2] === 'ip6') {
          if (!this.valid_ip(match[3], match[2])) return this.SPF_PERMERROR
          obj[match[2]] = [match[1], match[3]]
        } else {
          // split off the CIDR lengths before expanding macros, so an expanded
          // name (a local-part holding '/0', say) can't supply or hide them
          const target = parse_target(match[3])
          if (!target) {
            this.log_debug(`syntax error: ${mechanism}`)
            return this.SPF_PERMERROR
          }
          const has_cidr = target.cidr4 || target.cidr6
          if (has_cidr && !['a', 'mx'].includes(match[2])) {
            this.log_debug(`${match[2]} takes no CIDR length: ${mechanism}`)
            return this.SPF_PERMERROR
          }
          if (Number(target.cidr4) > 32 || Number(target.cidr6) > 128) {
            this.log_debug(`invalid CIDR length: ${mechanism}`)
            return this.SPF_PERMERROR
          }
          if (target.domain) {
            if (/%[^{%+-]/.exec(target.domain)) {
              this.log_debug('invalid macro string')
              return this.SPF_PERMERROR
            }
            target.domain = this.expand_macros(target.domain)
          }
          obj[match[2]] = [match[1], target]
        }

        mech_array.push(obj)
        // console.log(mech_array)
      } else if ((match = mod_regexp.exec(mechanism))) {
        this.log_debug(`found modifier: ${match}`)
        // match[1] = modifier
        // match[2] = name
        // Make sure we have a method
        if (!this[`mod_${match[1]}`]) {
          this.log_debug(`skipping unknown modifier: ${match[1]}`)
        } else {
          obj[match[1]] = match[2]
          mod_array.push(obj)
          // console.log(mod_array)
        }
      } else {
        // Syntax error
        this.log_debug(`syntax error: ${mechanism}`)
        return this.SPF_PERMERROR
      }
    }

    this.log_debug(`SPF record for '${this.domain}' validated OK`)

    // Run all the mechanisms first
    for (const mech of mech_array) {
      const [[func, args]] = Object.entries(mech)
      this.log_debug(
        `running mechanism: ${func} args=${JSON.stringify(args)} domain=${this.domain}`,
      )

      // RFC 7208 §4.6.4: at most 10 DNS-producing terms, so the 11th fails
      if (DNS_TERMS.has(func) && this.count >= this.LIMIT) {
        this.log_debug('lookup limit reached')
        return this.SPF_PERMERROR
      }

      const result = await this[`mech_${func}`](
        args && args.length ? args[0] : null,
        args && args.length ? args[1] : null,
      )

      // Re-check after the mechanism ran: it may have bumped this.count
      // past the limit internally, and we must not honor its verdict.
      if (this.count > this.LIMIT) {
        this.log_debug('lookup limit reached')
        return this.SPF_PERMERROR
      }
      if (this.void_count > this.VOID_LIMIT) {
        this.log_debug('void-lookup limit reached')
        return this.SPF_PERMERROR
      }

      // If we have a result other than SPF_NONE
      if (result && result !== this.SPF_NONE) return result
    }

    // run any modifiers
    for (const mod of mod_array) {
      const [[func, args]] = Object.entries(mod)
      this.log_debug(
        `running modifier: ${func} args=${args} domain=${this.domain}`,
      )

      if (DNS_TERMS.has(func) && this.count >= this.LIMIT) {
        this.log_debug('lookup limit reached')
        return this.SPF_PERMERROR
      }

      const result = await this[`mod_${func}`](args)

      if (this.count > this.LIMIT) {
        this.log_debug('lookup limit reached')
        return this.SPF_PERMERROR
      }
      if (this.void_count > this.VOID_LIMIT) {
        this.log_debug('void-lookup limit reached')
        return this.SPF_PERMERROR
      }

      // Return any result that is not SPF_NONE
      if (result && result !== this.SPF_NONE) return result
    }

    return this.SPF_NEUTRAL // default if no more mechanisms
  }

  async mech_all(qualifier) {
    return this.return_const(qualifier)
  }

  /**
   * @param {Target | string | null | undefined} args a parsed target, or its unexpanded text
   * @returns {Target}
   */
  target_of(args) {
    if (args !== null && typeof args === 'object') return args
    return parse_target(args) ?? {}
  }

  async mech_include(qualifier, args) {
    const { domain } = this.target_of(args)
    if (!domain) return this.SPF_PERMERROR
    // Avoid circular references
    if (this.been_there[domain]) {
      this.log_debug(`circular reference detected: ${domain}`)
      return this.SPF_NONE
    }
    this.count++
    this.been_there[domain] = true
    // Recurse, sharing count/void_count budgets per RFC 7208 §4.6.4.
    const recurse = new SPF(this.count, this.been_there, this.void_count)
    recurse.resolver = this.resolver
    recurse.dns_timeout_ms = this.dns_timeout_ms
    try {
      const result = await recurse.check_host(this.ip, domain, this.mail_from)
      this.count = recurse.count
      this.void_count = recurse.void_count
      this.log_debug(
        `mech_include: domain=${domain} returned=${this.const_translate(result)}`,
      )
      switch (result) {
        case this.SPF_PASS:
          // Store matching "include" mechanisms
          this.spf_record_include_match = {
            ...this.spf_record_include_match,
            ...recurse.spf_record_include_match,
          }
          this.spf_record_include_match[domain] = recurse.spf_record
          return this.SPF_PASS
        case this.SPF_FAIL:
        case this.SPF_SOFTFAIL:
        case this.SPF_NEUTRAL:
          return this.SPF_NONE
        case this.SPF_TEMPERROR:
          return this.SPF_TEMPERROR
        default:
          return this.SPF_PERMERROR
      }
    } catch (err) {
      this.log_debug(`mech_include: ${domain} error: ${err.message}`)
      return this.SPF_TEMPERROR
    }
  }

  async mech_exists(qualifier, args) {
    this.count++
    const { domain: exists } = this.target_of(args)
    if (!exists) return this.SPF_PERMERROR

    try {
      const addrs = await this._withTimeout(
        this.resolver.resolve(exists),
        `resolve ${exists}`,
      )
      this.log_debug(`mech_exists: ${exists} result=${addrs.join(',')}`)
      return this.return_const(qualifier)
    } catch (err) {
      this.log_debug(`mech_exists: ${err}`)
      if (this._is_void_err(err)) {
        this.void_count++
        return this.SPF_NONE
      }
      return this.SPF_TEMPERROR
    }
  }

  async mech_a(qualifier, args) {
    this.count++
    const { cidr4, cidr6, domain = this.domain } = this.target_of(args)
    // Calculate with IP method to use
    let resolve_method
    let cidr
    if (this.ip_ver === 'ipv4') {
      cidr = cidr4
      resolve_method = 'resolve4'
    } else if (this.ip_ver === 'ipv6') {
      cidr = cidr6
      resolve_method = 'resolve6'
    }
    // Use current domain
    let addrs
    try {
      addrs = await this._withTimeout(
        this.resolver[resolve_method](domain),
        `${resolve_method} ${domain}`,
      )
    } catch (err) {
      this.log_debug(`mech_a: ${err}`)
      if (this._is_void_err(err)) {
        this.void_count++
        return this.SPF_NONE
      }
      return this.SPF_TEMPERROR
    }

    if (!addrs) return this.SPF_NONE

    for (const addr of addrs) {
      if (cidr) {
        // CIDR
        const range = ipaddr.parse(addr)
        if (this.ipaddr.match(range, cidr)) {
          this.log_debug(`mech_a: ${this.ip} => ${addr}/${cidr}: MATCH!`)
          return this.return_const(qualifier)
        } else {
          this.log_debug(`mech_a: ${this.ip} => ${addr}/${cidr}: NO MATCH`)
        }
      } else {
        if (addr === this.ip) {
          return this.return_const(qualifier)
        } else {
          this.log_debug(`mech_a: ${this.ip} => ${addr}: NO MATCH`)
        }
      }
    }
    return this.SPF_NONE
  }

  async mech_mx(qualifier, args) {
    this.count++
    const { cidr4, cidr6, domain = this.domain } = this.target_of(args)
    // Fetch the MX records for the specified domain
    let mxes
    try {
      mxes = await this._withTimeout(
        net_utils.get_mx(domain),
        `get_mx ${domain}`,
      )
      mxes = mxes.filter((mx) => !net.isIP(mx.exchange)) // remove implicit MX
    } catch (err) {
      if (this._is_void_err(err)) {
        this.void_count++
        return this.SPF_NONE
      }
      return this.SPF_TEMPERROR
    }

    let addresses = []
    // RFC 7208 §4.6.4
    if (mxes.length > this.LIMIT) return this.SPF_PERMERROR

    let cidr
    for (const element of mxes) {
      const mx = element.exchange
      // Calculate which IP method to use
      let resolve_method
      if (this.ip_ver === 'ipv4') {
        cidr = cidr4
        resolve_method = 'resolve4'
      } else if (this.ip_ver === 'ipv6') {
        cidr = cidr6
        resolve_method = 'resolve6'
      }

      let addrs = []
      try {
        addrs = await this._withTimeout(
          this.resolver[resolve_method](mx),
          `${resolve_method} ${mx}`,
        )
      } catch (err) {
        if (!this._is_void_err(err)) return this.SPF_TEMPERROR
      }

      this.log_debug(`mech_mx: mx=${mx} addresses=${addrs?.join(',')}`)
      addresses = addrs ? addrs.concat(addresses) : []
    }

    if (!addresses.length) return this.SPF_NONE
    this._found_mx_addrs = addresses

    // All queries run; see if our IP matches
    if (cidr) {
      // CIDR match type
      for (const address of addresses) {
        const range = ipaddr.parse(address)
        if (this.ipaddr.match(range, cidr)) {
          this.log_debug(`mech_mx: ${this.ip} => ${address}/${cidr}: MATCH!`)
          return this.return_const(qualifier)
        } else {
          this.log_debug(`mech_mx: ${this.ip} => ${address}/${cidr}: NO MATCH`)
        }
      }
      // No matches
      return this.SPF_NONE
    } else {
      if (addresses.includes(this.ip)) {
        this.log_debug(`mech_mx: ${this.ip} => ${addresses.join(',')}: MATCH!`)
        return this.return_const(qualifier)
      } else {
        this.log_debug(
          `mech_mx: ${this.ip} => ${addresses.join(',')}: NO MATCH`,
        )
        return this.SPF_NONE
      }
    }
  }

  async mech_ptr(qualifier, args) {
    this.count++
    const { domain = this.domain } = this.target_of(args)
    // First do a PTR lookup for the connecting IP
    let ptrs
    try {
      ptrs = await this._withTimeout(
        this.resolver.reverse(this.ip),
        `reverse ${this.ip}`,
      )
    } catch (err) {
      this.log_debug(`mech_ptr: lookup=${this.ip} => ${err}`)
      if (this._is_void_err(err)) this.void_count++
      return this.SPF_NONE
    }

    let resolve_method
    if (this.ip_ver === 'ipv4') resolve_method = 'resolve4'
    if (this.ip_ver === 'ipv6') resolve_method = 'resolve6'
    const names = []
    // RFC 7208 §4.6.4
    if (ptrs.length > this.LIMIT) return this.SPF_PERMERROR

    for (const ptr of ptrs) {
      try {
        const addrs = await this._withTimeout(
          this.resolver[resolve_method](ptr),
          `${resolve_method} ${ptr}`,
        )
        for (const addr of addrs) {
          if (addr === this.ip) {
            this.log_debug(`mech_ptr: ${this.ip} => ${ptr} => ${addr}: MATCH!`)
            names.push(ptr.toLowerCase())
          } else {
            this.log_debug(
              `mech_ptr: ${this.ip} => ${ptr} => ${addr}: NO MATCH`,
            )
          }
        }
      } catch (err) {
        // Skip on error
        this.log_debug(`mech_ptr: lookup=${ptr} => ${err}`)
        continue
      }
    }

    // RFC 7208 §5.5: a PTR mechanism matches when the validated name
    // equals the target domain or is a subdomain of it. Suffix match
    // with a leading-dot boundary; no regex, so no metacharacter
    // escaping concerns.
    const target = domain.toLowerCase()
    const dotTarget = `.${target}`
    for (const name of names) {
      const lname = name.toLowerCase()
      if (lname === target || lname.endsWith(dotTarget)) {
        this.log_debug(`mech_ptr: ${name} => ${domain}: MATCH!`)
        return this.return_const(qualifier)
      }
      this.log_debug(`mech_ptr: ${name} => ${domain}: NO MATCH`)
    }
    return this.SPF_NONE
  }

  async mech_ip(qualifier, args) {
    const cidr = args.substr(1)
    const match = /^([^/ ]+)(?:\/(\d+))?$/.exec(cidr)
    if (!match) return this.SPF_NONE

    // match[1] == ip
    // match[2] == mask
    try {
      if (!match[2]) {
        // Default masks for each IP version
        if (this.ip_ver === 'ipv4') match[2] = '32'
        if (this.ip_ver === 'ipv6') match[2] = '128'
      }
      const range = ipaddr.parse(match[1])
      const rtype = range.kind()
      if (this.ip_ver !== rtype) {
        this.log_debug(`mech_ip: ${this.ip} => ${cidr}: SKIP`)
        return this.SPF_NONE
      }
      if (this.ipaddr.match(range, match[2])) {
        this.log_debug(`mech_ip: ${this.ip} => ${cidr}: MATCH!`)
        return this.return_const(qualifier)
      } else {
        this.log_debug(`mech_ip: ${this.ip} => ${cidr}: NO MATCH`)
      }
    } catch (e) {
      this.log_debug(e.message)
      return this.SPF_PERMERROR
    }
    return this.SPF_NONE
  }

  async mod_redirect(domain) {
    // Avoid circular references
    if (this.been_there[domain]) {
      this.log_debug(`circular reference detected: ${domain}`)
      return this.SPF_NONE
    }
    this.count++
    this.been_there[domain] = 1
    const result = await this.check_host(this.ip, domain, this.mail_from)
    // RFC 7208 §6.1: a redirect to a domain with no SPF record is a permerror
    return result === this.SPF_NONE ? this.SPF_PERMERROR : result
  }

  async mod_exp() {
    // NOT IMPLEMENTED
    return this.SPF_NONE
  }

  async mod_v() {
    return this.SPF_NONE
  }
}
