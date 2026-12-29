export type FiniteOperation = 'read' | 'search'

export class FiniteAgentSdk {
  constructor(private baseUrl: string, private agentApiKey: string) {}

  async requestAccess(resourceId: string, operation: FiniteOperation, justification: string) {
    return this.request('/agent/access-requests', 'POST', { resource_id: resourceId, operation, justification })
  }

  async gateway(resourceId: string, visitorBadge: string, operation: FiniteOperation = 'read') {
    const response = await fetch(`${this.baseUrl}/gateway/resources/${encodeURIComponent(resourceId)}?operation=${operation}`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${visitorBadge}`, 'X-Request-ID': crypto.randomUUID() },
    })
    const body = await response.json().catch(() => ({}))
    if (!response.ok) throw new Error(typeof body.detail === 'string' ? body.detail : JSON.stringify(body.detail || body))
    return body
  }

  private async request(path: string, method: string, body: unknown) {
    const response = await fetch(`${this.baseUrl}${path}`, {
      method,
      headers: { 'Content-Type': 'application/json', 'X-Agent-Key': this.agentApiKey },
      body: JSON.stringify(body),
    })
    const data = await response.json().catch(() => ({}))
    if (!response.ok) throw new Error(typeof data.detail === 'string' ? data.detail : JSON.stringify(data.detail || data))
    return data
  }
}
