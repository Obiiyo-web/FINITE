import { createClient } from '@supabase/supabase-js'

const url = import.meta.env.VITE_SUPABASE_URL as string | undefined
const anonKey = import.meta.env.VITE_SUPABASE_ANON_KEY as string | undefined

function isPublicKey(key: string | undefined): key is string {
  if (!key || key.startsWith('sb_secret_')) return false
  const payload = key.split('.')[1]
  if (!payload) return true
  try {
    const claims = JSON.parse(atob(payload.replace(/-/g, '+').replace(/_/g, '/')))
    return claims.role !== 'service_role'
  } catch {
    return true
  }
}

const publicKey = isPublicKey(anonKey) ? anonKey : null
export const supabase = url && publicKey
  ? createClient(url, publicKey, { auth: { persistSession: true, autoRefreshToken: true, detectSessionInUrl: true } })
  : null

export async function signInWithGoogle() {
  if (!supabase) throw new Error('Supabase Google login is not configured')
  const { error } = await supabase.auth.signInWithOAuth({
    provider: 'google',
    options: { redirectTo: window.location.origin },
  })
  if (error) throw error
}

export async function getSupabaseAccessToken(): Promise<string | null> {
  if (!supabase) return null
  const { data } = await supabase.auth.getSession()
  return data.session?.access_token || null
}
