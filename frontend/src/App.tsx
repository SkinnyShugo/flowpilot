import { lazy, Suspense } from 'react'
import { BrowserRouter, Route, Routes } from 'react-router-dom'
import { Toaster } from '@/components/ui/sonner'
import { TooltipProvider } from '@/components/ui/tooltip'
import { ThemeProvider } from '@/lib/theme'
import { AppShell } from '@/components/layout/AppShell'
import Dashboard from '@/pages/Dashboard'
import Workflows from '@/pages/Workflows'
import Runs from '@/pages/Runs'
import Issues from '@/pages/Issues'
import Approvals from '@/pages/Approvals'
import Providers from '@/pages/Providers'
import LogGrid from '@/pages/LogGrid'
import Login from '@/pages/Login'
import Users from '@/pages/Users'
import Security from '@/pages/Security'
import KeyManagement from '@/pages/KeyManagement'
import { AuthProvider, RequireAuth, RequirePermission } from '@/lib/auth'

const WorkflowBuilder = lazy(() => import('@/pages/WorkflowBuilder'))
const RunDetail = lazy(() => import('@/pages/RunDetail'))
const Coding = lazy(() => import('@/pages/Coding'))

function NotFound() {
  return <div className="p-8"><h1 className="text-xl font-semibold">Not found</h1></div>
}

export function AppRoutes() {
  return (
    <Suspense fallback={<div className="text-muted-foreground p-8">Loading…</div>}>
      <Routes>
        <Route path="login" element={<Login />} />
        <Route element={<RequireAuth><AppShell /></RequireAuth>}>
          <Route index element={<Dashboard />} />
          <Route path="workflows" element={<Workflows />} />
          <Route path="workflows/:id" element={<WorkflowBuilder />} />
          <Route path="runs" element={<Runs />} />
          <Route path="runs/:id" element={<RunDetail />} />
          <Route path="issues" element={<Issues />} />
          <Route path="approvals" element={<Approvals />} />
          <Route path="providers" element={<Providers />} />
          <Route path="logs" element={<LogGrid />} />
          <Route path="code" element={<Coding />} />
          <Route path="users" element={<RequirePermission perm="users:manage"><Users /></RequirePermission>} />
          <Route path="account/security" element={<Security />} />
          <Route path="settings/keys" element={<RequirePermission perm="secrets:manage"><KeyManagement /></RequirePermission>} />
          <Route path="*" element={<NotFound />} />
        </Route>
      </Routes>
    </Suspense>
  )
}

export default function App() {
  return (
    <ThemeProvider>
      <TooltipProvider>
        <BrowserRouter><AuthProvider><AppRoutes /></AuthProvider></BrowserRouter>
        <Toaster richColors position="bottom-right" />
      </TooltipProvider>
    </ThemeProvider>
  )
}
