import DSN from '@haraka/dsn'
import * as net_utils from '@haraka/net-utils'
import * as utils from '@haraka/utils'

import { SPF } from './lib/spf.js'

export { SPF }

export function register() {
  // Override logging in SPF module
  SPF.prototype.log_debug = (str) => this.logdebug(str)

  this.load_spf_ini()

  this.register_hook('helo', 'helo_spf')
  this.register_hook('ehlo', 'helo_spf')
}

export function load_spf_ini() {
  this.SPF = SPF

  this.cfg = this.config.get(
    'spf.ini',
    {
      booleans: [
        '-defer.helo_temperror',
        '-defer.mfrom_temperror',

        '-defer_relay.helo_temperror',
        '-defer_relay.mfrom_temperror',

        '-deny.helo_none',
        '-deny.helo_softfail',
        '-deny.helo_fail',
        '-deny.helo_permerror',
        '-deny.mfrom_none',
        '-deny.mfrom_softfail',
        '-deny.mfrom_fail',
        '-deny.mfrom_permerror',
        '-deny.openspf_text',

        '-deny_relay.helo_none',
        '-deny_relay.helo_softfail',
        '-deny_relay.helo_fail',
        '-deny_relay.helo_permerror',
        '-deny_relay.mfrom_none',
        '-deny_relay.mfrom_softfail',
        '-deny_relay.mfrom_fail',
        '-deny_relay.mfrom_permerror',
        '-deny_relay.openspf_text',

        '-skip.relaying',
        '-skip.auth',
      ],
    },
    () => this.load_spf_ini(),
  )

  if (!this.cfg.relay) this.cfg.relay = { context: 'sender' }
  this.cfg.lookup_timeout = this.cfg.main.lookup_timeout || this.timeout - 1
  // Per-DNS-query timeout (seconds). Smaller than lookup_timeout lets a
  // single slow/black-holed query fail without burning the whole hook.
  this.cfg.dns_timeout =
    this.cfg.main.dns_timeout || Math.max(1, this.cfg.lookup_timeout - 1)
}

/** This host's public IP, for relay context=myself. */
export function get_public_ip() {
  return net_utils.get_public_ip()
}

export function _configure_spf(spf, connection) {
  spf.dns_timeout_ms = this.cfg.dns_timeout * 1000
  // RFC 7208 §7.3: %{p} macro expands to a validated PTR name. Reuse
  // the fcrdns plugin's forward-confirmed list if available; fall
  // back to "unknown" otherwise.
  const fcrdns = connection?.results?.get?.('fcrdns')
  if (fcrdns?.fcrdns?.length) spf.p_name = fcrdns.fcrdns[0]
  return spf
}

/**
 * Settles with the lookup's value, or with undefined once lookup_timeout passes.
 * @template T
 * @param {object} connection
 * @param {Promise<T>} lookup
 * @returns {Promise<T | undefined>}
 */
export function within_timeout(connection, lookup) {
  let timer
  const timeout = new Promise((resolve) => {
    timer = setTimeout(() => {
      connection.loginfo(this, 'timeout')
      resolve(undefined)
    }, this.cfg.lookup_timeout * 1000)
    timer.unref()
  })
  return Promise.race([lookup, timeout]).finally(() => clearTimeout(timer))
}

export async function helo_spf(next, connection, helo) {
  // bypass auth'ed or relay'ing hosts
  const skip_reason = this.skip_hosts(connection)
  if (skip_reason) {
    connection.results.add(this, { skip: `helo(${skip_reason})` })
    return next()
  }

  if (connection.remote.is_private) {
    connection.results.add(this, { skip: 'helo(private_ip)' })
    return next()
  }

  // RFC 7208 §2.3: SPF clients must be prepared for the HELO
  // identity to be malformed or an IP address literal.
  if (net_utils.is_ip_literal(helo)) {
    connection.results.add(this, { skip: 'helo(ip_literal)' })
    return next()
  }

  // avoid 2nd EHLO evaluation if EHLO host is identical
  const results = connection.results.get(this)
  if (results && results.domain === helo) return next()

  const spf = this._configure_spf(new SPF(), connection)
  let result
  try {
    result = await this.within_timeout(
      connection,
      spf.check_host(connection.remote.ip, helo, null),
    )
  } catch (err) {
    connection.logerror(this, err)
    return next()
  }
  if (result === undefined) return next()

  const host = connection.hello.host
  this.log_result(
    connection,
    'helo',
    host,
    `postmaster@${host}`,
    spf.result(result),
  )

  connection.notes.spf_helo = result // used between hooks
  connection.results.add(this, {
    scope: 'helo',
    result: spf.result(result),
    domain: host,
    emit: true,
  })
  if (spf.result(result) === 'Pass')
    connection.results.add(this, { pass: host })
  next()
}

/**
 * Checks the MAIL FROM domain. The client IP is checked first: a relay could be
 * sending inbound mail from a non-local domain, which could cause an incorrect
 * SPF Fail if the public IP were checked first. With relay context=myself, a
 * result other than Pass is checked again against this host's public IP.
 * @returns {Promise<{ spf: SPF, result: number, ip: string }>}
 */
export async function check_mfrom(connection, host, mfrom) {
  const spf = this._configure_spf(new SPF(), connection)
  spf.helo = connection.hello?.host
  const result = await spf.check_host(connection.remote.ip, host, mfrom)
  const ip = connection.remote.ip

  if (!connection.relaying || this.cfg.relay.context === 'sender') {
    return { spf, result, ip }
  }

  if (spf.result(result).toLowerCase() === 'pass') return { spf, result, ip }

  const my_public_ip = await this.get_public_ip()
  if (!my_public_ip) throw new Error('failed to discover public IP')
  const public_spf = this._configure_spf(new SPF(), connection)
  public_spf.helo = spf.helo
  return {
    spf: public_spf,
    result: await public_spf.check_host(my_public_ip, host, mfrom),
    ip: my_public_ip,
  }
}

export async function hook_mail(next, connection, params) {
  const txn = connection?.transaction
  if (!txn) return next()

  const skip_reason = this.skip_hosts(connection)
  if (skip_reason) {
    txn.results.add(this, { skip: `host(${skip_reason})` })
    return next(CONT, `skipped because host(${skip_reason})`)
  }

  if (connection.remote?.is_private) {
    if (!connection.relaying) return next()
    if (this.cfg.relay?.context !== 'myself') {
      txn.results.add(this, { skip: 'host(private_ip)' })
      return next(CONT, 'envelope from private IP space')
    }
  }

  const mfrom = params[0].address
  const host = params[0].host

  if (connection.notes?.spf_helo) {
    const spf = this._configure_spf(new SPF(), connection)
    const h_result = connection.notes.spf_helo
    const h_host = connection.hello?.host
    this.save_to_header(connection, spf, h_result, mfrom, h_host, 'helo')

    if (!host) {
      // Use results from HELO if the return-path is null
      const auth_result = spf.result(h_result).toLowerCase()
      connection.auth_results(
        `spf=${auth_result} smtp.helo=${utils.auth_results_value(h_host)}`,
      )

      const sender = `<> via ${h_host}`
      return this.return_results(
        next,
        connection,
        spf,
        'helo',
        h_result,
        sender,
      )
    }
  }

  if (!host) return next() // null-sender

  let checked
  try {
    checked = await this.within_timeout(
      connection,
      this.check_mfrom(connection, host, mfrom),
    )
  } catch (err) {
    connection.logerror(this, err)
    return next()
  }
  if (checked === undefined) return next()

  const { spf, result, ip } = checked
  this.log_result(connection, 'mfrom', host, mfrom, spf.result(result), ip)
  this.save_to_header(connection, spf, result, mfrom, host, 'mailfrom', ip)

  const auth_result = spf.result(result).toLowerCase()
  connection.auth_results(
    `spf=${auth_result} smtp.mailfrom=${utils.auth_results_value(host)}`,
  )

  txn.notes.spf_mail_result = spf.result(result)
  txn.notes.spf_mail_record = spf.spf_record
  txn.results.add(this, {
    scope: 'mfrom',
    result: spf.result(result),
    domain: host,
    emit: true,
  })
  if (spf.result(result) === 'Pass')
    connection.results.add(this, { pass: host })
  this.return_results(next, connection, spf, 'mfrom', result, mfrom)
}

export function log_result(connection, scope, host, mfrom, result, ip) {
  const show_ip = ip || connection.remote.ip
  connection.loginfo(
    this,
    `identity=${scope} ip=${show_ip} domain="${host}" mfrom=<${mfrom}> result=${result}`,
  )
}

export function return_results(next, connection, spf, scope, result, sender) {
  const msgpre = scope === 'helo' ? `sender ${sender}` : `sender <${sender}>`
  const deny = connection.relaying ? 'deny_relay' : 'deny'
  const defer = connection.relaying ? 'defer_relay' : 'defer'
  const sender_id = scope === 'helo' ? connection.hello?.host : sender
  // openspf.org lapsed; the SPF project serves this page from open-spf.org
  const why = new URLSearchParams({
    s: scope,
    id: sender_id,
    ip: connection.remote.ip,
  })
  const openspf_url = `http://www.open-spf.org/Why/?${why}`
  let text
  switch (result) {
    case spf.SPF_NONE:
      if (this.cfg[deny][`${scope}_none`]) {
        text = this.cfg[deny].openspf_text
          ? DSN.sec_unauthorized(openspf_url)
          : `${msgpre} SPF record not found`
        return next(DENY, text)
      }
      return next()
    case spf.SPF_NEUTRAL:
    case spf.SPF_PASS:
      return next()
    case spf.SPF_SOFTFAIL:
      if (this.cfg[deny][`${scope}_softfail`]) {
        text = this.cfg[deny].openspf_text
          ? DSN.sec_spf_fail(openspf_url)
          : `${msgpre} SPF SoftFail`
        return next(DENY, text)
      }
      return next()
    case spf.SPF_FAIL:
      if (this.cfg[deny][`${scope}_fail`]) {
        text = this.cfg[deny].openspf_text
          ? DSN.sec_spf_fail(openspf_url)
          : `${msgpre} SPF Fail`
        return next(DENY, text)
      }
      return next()
    case spf.SPF_TEMPERROR:
      if (this.cfg[defer][`${scope}_temperror`]) {
        return next(
          DENYSOFT,
          DSN.sec_spf_error(`${msgpre} SPF Temporary Error`),
        )
      }
      return next()
    case spf.SPF_PERMERROR:
      if (this.cfg[deny][`${scope}_permerror`]) {
        return next(DENY, DSN.sec_spf_fail(`${msgpre} SPF Permanent Error`))
      }
      return next()
    default:
      connection.logerror(this, `unknown result code=${result}`)
      return next()
  }
}

export function save_to_header(connection, spf, result, mfrom, host, id, ip) {
  if (!connection?.transaction) return

  const des = result === spf.SPF_PASS ? 'designates' : 'does not designate'
  const checked_ip = ip || connection.remote.ip
  const identity = `identity=${id}; client-ip=${checked_ip}`
  connection.transaction.add_leading_header(
    'Received-SPF',
    `${spf.result(result)}\r
\t(domain of ${host} ${des} ${checked_ip} as permitted sender)\r
\treceiver=${connection.local.host};\r
\t${identity} helo=${connection.hello.host};\r
\tenvelope-from=<${mfrom}>`,
  )
}

export function skip_hosts(connection) {
  const skip = this?.cfg?.skip
  if (skip) {
    if (skip.relaying && connection.relaying) return 'relay'
    if (skip.auth && connection.notes.auth_user) return 'auth'
  }
}
