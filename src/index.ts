import { Hono } from 'hono'

type AfdianWebhookOrder = {
  outTradeNo: string
  userId: string
  planId: string
  totalAmount: string
}

type AfdianOrder = AfdianWebhookOrder & {
  showAmount: string
  status: number
  remark: string
}

const textEncoder = new TextEncoder()

const isRecord = (value: unknown): value is Record<string, unknown> =>
  typeof value === 'object' && value !== null && !Array.isArray(value)

const isBoundedString = (value: unknown, maximumLength: number, allowEmpty = false): value is string =>
  typeof value === 'string' && value.length <= maximumLength && (allowEmpty || value.length > 0)

const getErrorMessage = (error: unknown) => (error instanceof Error ? error.message : 'Unknown error')

const decodeBase64 = (value: string): Uint8Array<ArrayBuffer> | null => {
  if (!/^[A-Za-z0-9+/]+={0,2}$/.test(value)) return null

  try {
    return Uint8Array.from(atob(value), (character) => character.charCodeAt(0))
  } catch {
    return null
  }
}

const afdianPublicKey = (() => {
  const afdianPublicKeyBytes = decodeBase64(
    [
      'MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAwwdaCg1Bt+UKZKs0R54y',
      'lYnuANma49IpgoOwNmk3a0rhg/PQuhUJ0EOZSowIC44l0K3+fqGns3Ygi4AfmEfS',
      '4EKbdk1ahSxu7Zkp2rHMt+R9GarQFQkwSS/5x1dYiHNVMiR8oIXDgjmvxuNes2Cr',
      '8fw9dEF0xNBKdkKgG2qAawcN1nZrdyaKWtPVT9m2Hl0ddOO9thZmVLFOb9NVzgYf',
      'jEgI+KWX6aY19Ka/ghv/L4t1IXmz9pctablN5S0CRWpJW3Cn0k6zSXgjVdKm4uN7',
      'jRlgSRaf/Ind46vMCm3N2sgwxu/g3bnooW+db0iLo13zzuvyn727Q3UDQ0MmZcEW',
      'MQIDAQAB'
    ].join('')
  )
  if (afdianPublicKeyBytes === null) throw new Error('Invalid embedded Afdian public key')

  return crypto.subtle.importKey(
    'spki',
    afdianPublicKeyBytes,
    {
      name: 'RSASSA-PKCS1-v1_5',
      hash: 'SHA-256'
    },
    false,
    ['verify']
  )
})()

const queryAfdianOrder = async (outTradeNo: string, environment: Env): Promise<AfdianOrder | null> => {
  if (!environment.AFDIAN_USER_ID || !environment.AFDIAN_API_TOKEN)
    throw new Error('Afdian API credentials are missing')

  const serializedParameters = JSON.stringify({ out_trade_no: outTradeNo })
  const timestamp = Math.floor(Date.now() / 1000)

  const afdianResponse = await fetch('https://ifdian.net/api/open/query-order', {
    method: 'POST',
    headers: {
      Accept: 'application/json',
      'Content-Type': 'application/json'
    },
    body: JSON.stringify({
      user_id: environment.AFDIAN_USER_ID,
      params: serializedParameters,
      ts: timestamp,
      sign: Array.from(
        new Uint8Array(
          await crypto.subtle.digest(
            'MD5',
            textEncoder.encode(
              `${environment.AFDIAN_API_TOKEN}params${serializedParameters}ts${timestamp}user_id${environment.AFDIAN_USER_ID}`
            )
          )
        ),
        (byte) => byte.toString(16).padStart(2, '0')
      ).join('')
    }),
    redirect: 'manual'
  })

  if (!afdianResponse.ok) {
    void afdianResponse.body?.cancel().catch(() => undefined)
    throw new Error(`Afdian order query failed with HTTP ${afdianResponse.status}`)
  }

  const responseBody: unknown = await afdianResponse.json()
  if (
    !isRecord(responseBody) ||
    responseBody.ec !== 200 ||
    !isRecord(responseBody.data) ||
    !Array.isArray(responseBody.data.list)
  )
    throw new Error('Afdian order query returned an invalid response')

  const matchingOrders = responseBody.data.list.filter(
    (order: unknown): order is Record<string, unknown> => isRecord(order) && order.out_trade_no === outTradeNo
  )
  if (matchingOrders.length !== 1) return null

  const {
    out_trade_no: canonicalOutTradeNo,
    user_id: userId,
    plan_id: planId,
    total_amount: totalAmount,
    show_amount: showAmount,
    status,
    remark
  } = matchingOrders[0]

  if (
    !isBoundedString(canonicalOutTradeNo, 128) ||
    !isBoundedString(userId, 128) ||
    !isBoundedString(planId, 128, true) ||
    !isBoundedString(totalAmount, 64) ||
    !isBoundedString(showAmount, 64) ||
    typeof status !== 'number' ||
    !isBoundedString(remark, 10_000, true)
  )
    return null

  return {
    outTradeNo: canonicalOutTradeNo,
    userId,
    planId,
    totalAmount,
    showAmount,
    status,
    remark
  }
}

const processAfdianOrder = async (
  { outTradeNo, userId, planId, totalAmount }: AfdianWebhookOrder,
  environment: Env
): Promise<void> => {
  try {
    const order = await queryAfdianOrder(outTradeNo, environment)
    if (order === null) return

    if (
      order.outTradeNo !== outTradeNo ||
      order.userId !== userId ||
      order.planId !== planId ||
      order.totalAmount !== totalAmount
    )
      return

    if (order.status !== 2) return

    const amountMatch = /^(\d+)(?:\.(\d{1,2}))?$/.exec(order.showAmount)
    if (amountMatch === null) return

    if (BigInt(amountMatch[1]) * 100n + BigInt((amountMatch[2] ?? '').padEnd(2, '0')) < 5_000n) return

    const emailAddress = order.remark.trim()
    const emailParts = emailAddress.split('@')
    const [localPart, domain = ''] = emailParts
    const domainLabels = domain.split('.')

    if (
      emailParts.length !== 2 ||
      emailAddress.length > 254 ||
      localPart.length > 64 ||
      localPart.startsWith('.') ||
      localPart.endsWith('.') ||
      localPart.includes('..') ||
      !/^[A-Za-z0-9!#$%&'*+/=?^_`{|}~.-]+$/.test(localPart) ||
      domain.length > 253 ||
      domainLabels.length < 2 ||
      domainLabels.some((label) => !/^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$/.test(label))
    )
      return

    if (!environment.CLERK_SECRET_KEY) throw new Error('Clerk secret key is missing')

    const clerkResponse = await fetch('https://api.clerk.com/v1/invitations', {
      method: 'POST',
      headers: {
        Accept: 'application/json',
        Authorization: `Bearer ${environment.CLERK_SECRET_KEY}`,
        'Clerk-API-Version': '2026-05-12',
        'Content-Type': 'application/json'
      },
      body: JSON.stringify({ email_address: emailAddress }),
      redirect: 'manual'
    })

    void clerkResponse.body?.cancel().catch(() => undefined)
    if (!clerkResponse.ok) throw new Error(`Clerk invitation failed with HTTP ${clerkResponse.status}`)
  } catch (error) {
    console.error(`Failed to process Afdian order ${outTradeNo}: ${getErrorMessage(error)}`)
  }
}

export default new Hono<{ Bindings: Env }>()
  .onError((error, context) => {
    console.error(`Unhandled webhook error: ${getErrorMessage(error)}`)
    return context.json({ ec: 500, em: 'Internal Server Error' }, 500)
  })
  .get('/', (context) => context.redirect('https://accounts.spacetimee.xyz', 308))
  .post('/afdian/webhooks', async (context) => {
    const requestBody = await context.req.json<unknown>().catch(() => undefined)
    if (requestBody === undefined) return context.json({ ec: 400, em: 'Invalid JSON' }, 400)

    if (
      !isRecord(requestBody) ||
      requestBody.ec !== 200 ||
      !isRecord(requestBody.data) ||
      requestBody.data.type !== 'order'
    )
      return context.json({ ec: 400, em: 'Invalid webhook' }, 400)

    const { order, sign: signature } = requestBody.data
    if (!isRecord(order) || !isBoundedString(signature, 512))
      return context.json({ ec: 400, em: 'Invalid webhook' }, 400)

    const { out_trade_no: outTradeNo, user_id: userId, plan_id: planId, total_amount: totalAmount } = order

    if (
      !isBoundedString(outTradeNo, 128) ||
      !isBoundedString(userId, 128) ||
      !isBoundedString(planId, 128, true) ||
      !isBoundedString(totalAmount, 64)
    )
      return context.json({ ec: 400, em: 'Invalid webhook' }, 400)

    try {
      const signatureBytes = decodeBase64(signature)
      if (
        signatureBytes?.length !== 256 ||
        !(await crypto.subtle.verify(
          'RSASSA-PKCS1-v1_5',
          await afdianPublicKey,
          signatureBytes,
          textEncoder.encode(`${outTradeNo}${userId}${planId}${totalAmount}`)
        ))
      )
        return context.json({ ec: 403, em: 'Invalid signature' }, 403)
    } catch (error) {
      console.error(`Failed to verify Afdian webhook signature: ${getErrorMessage(error)}`)
      return context.json({ ec: 500, em: 'Signature verification failed' }, 500)
    }

    context.executionCtx.waitUntil(
      processAfdianOrder({ outTradeNo, userId, planId, totalAmount }, context.env)
    )
    return context.json({ ec: 200, em: '' })
  })
  .all('/afdian/webhooks', (context) =>
    context.json({ ec: 405, em: 'Method Not Allowed' }, 405, { Allow: 'POST' })
  )
  .notFound((context) => context.text('Not Found', 404))
