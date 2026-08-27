/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import fs from 'node:fs'
import { Readable } from 'node:stream'
import { finished } from 'node:stream/promises'
import { type Request, type Response, type NextFunction } from 'express'
import net from 'node:net'
import dns from 'node:dns'

import * as security from '../lib/insecurity'
import { UserModel } from '../models/user'
import * as utils from '../lib/utils'
import logger from '../lib/logger'

async function resolveIp (hostname: string): Promise<string | null> {
  return new Promise((resolve) => {
    dns.lookup(hostname, { all: false }, (err, address) => {
      if (err) {
        resolve(null)
      } else {
        resolve(address)
      }
    })
  })
}

function isPrivateIp (ip: string): boolean {
  if (net.isIPv4(ip)) {
    const parts = ip.split('.').map(Number)
    if (parts.length !== 4 || parts.some(isNaN)) {
      return true
    }
    const [a, b, c, d] = parts

    // 0.0.0.0/8
    if (a === 0) return true
    // 10.0.0.0/8
    if (a === 10) return true
    // 127.0.0.0/8
    if (a === 127) return true
    // 169.254.0.0/16
    if (a === 169 && b === 254) return true
    // 172.16.0.0/12
    if (a === 172 && (b >= 16 && b <= 31)) return true
    // 192.168.0.0/16
    if (a === 192 && b === 168) return true
    // 100.64.0.0/10 (CGNAT)
    if (a === 100 && (b >= 64 && b <= 127)) return true
    // 192.0.0.0/24
    if (a === 192 && b === 0 && c === 0) return true
    // 192.0.2.0/24
    if (a === 192 && b === 0 && c === 2) return true
    // 198.18.0.0/15
    if (a === 198 && (b === 18 || b === 19)) return true
    // 198.51.100.0/24
    if (a === 198 && b === 51 && c === 100) return true
    // 203.0.113.0/24
    if (a === 203 && b === 0 && c === 113) return true
    // Class E (240.0.0.0/4)
    if (a >= 240) return true

    return false
  }

  if (net.isIPv6(ip)) {
    const normalized = ip.toLowerCase()
    if (normalized === '::1' || normalized === '::') return true
    if (normalized.startsWith('fe80:') || normalized.startsWith('fe90:') || normalized.startsWith('fea0:') || normalized.startsWith('feb0:')) return true
    if (normalized.startsWith('fc') || normalized.startsWith('fd')) return true
    return false
  }

  return true
}

export function profileImageUrlUpload () {
  return async (req: Request, res: Response, next: NextFunction) => {
    if (req.body.imageUrl !== undefined) {
      const url = req.body.imageUrl
      if (url.match(/(.)*solve\/challenges\/server-side(.)*/) !== null) req.app.locals.abused_ssrf_bug = true
      const loggedInUser = security.authenticatedUsers.get(req.cookies.token)
      if (loggedInUser) {
        try {
          let parsedUrl: URL
          try {
            parsedUrl = new URL(url)
          } catch {
            throw new Error('BlockedSSRF: Invalid URL format')
          }

          if (parsedUrl.protocol !== 'http:' && parsedUrl.protocol !== 'https:') {
            throw new Error('BlockedSSRF: Only HTTP and HTTPS protocols are allowed')
          }

          const host = parsedUrl.hostname
          const ipOrHost = (host.startsWith('[') && host.endsWith(']')) ? host.slice(1, -1) : host
          const lowerHost = ipOrHost.toLowerCase()

          if (lowerHost === 'localhost' || lowerHost.endsWith('.localhost') || lowerHost === 'localhost.localdomain') {
            throw new Error('BlockedSSRF: Access to local host is not allowed')
          }

          const resolvedIp = await resolveIp(ipOrHost)
          if (!resolvedIp) {
            throw new Error('BlockedSSRF: Host could not be resolved')
          }
          if (isPrivateIp(resolvedIp)) {
            throw new Error('BlockedSSRF: Access to private/local network is not allowed')
          }

          const response = await fetch(url)
          if (!response.ok || !response.body) {
            throw new Error('url returned a non-OK status code or an empty body')
          }
          const ext = ['jpg', 'jpeg', 'png', 'svg', 'gif'].includes(url.split('.').slice(-1)[0].toLowerCase()) ? url.split('.').slice(-1)[0].toLowerCase() : 'jpg'
          const fileStream = fs.createWriteStream(`frontend/dist/frontend/assets/public/images/uploads/${loggedInUser.data.id}.${ext}`, { flags: 'w' })
          await finished(Readable.fromWeb(response.body as any).pipe(fileStream))
          const user = await UserModel.findByPk(loggedInUser.data.id)
          await user?.update({ profileImage: `/assets/public/images/uploads/${loggedInUser.data.id}.${ext}` })
        } catch (error: any) {
          if (error && typeof error.message === 'string' && error.message.startsWith('BlockedSSRF:')) {
            next(error)
            return
          }
          try {
            const user = await UserModel.findByPk(loggedInUser.data.id)
            await user?.update({ profileImage: url })
            logger.warn(`Error retrieving user profile image: ${utils.getErrorMessage(error)}; using image link directly`)
          } catch (error) {
            next(error)
            return
          }
        }
      } else {
        next(new Error('Blocked illegal activity by ' + req.socket.remoteAddress))
        return
      }
    }
    res.location(process.env.BASE_PATH + '/profile')
    res.redirect(process.env.BASE_PATH + '/profile')
  }
}
