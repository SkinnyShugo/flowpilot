import { LogOut } from 'lucide-react'
import { Button } from '@/components/ui/button'
import { useAuth } from '@/lib/auth'

export function UserMenu() {
  const { user, logout } = useAuth()
  if (!user) return null
  return (
    <div className="flex items-center gap-2">
      <div className="hidden text-right text-xs leading-tight sm:block">
        <div className="font-medium">{user.name || user.email || user.sub}</div>
        <div className="text-muted-foreground">{(user.roles ?? []).join(', ')}</div>
      </div>
      <Button variant="ghost" size="icon" aria-label="Sign out" onClick={() => void logout()}><LogOut className="size-4" /></Button>
    </div>
  )
}
