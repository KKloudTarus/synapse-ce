import { act, fireEvent, render, screen, waitFor, within } from '@testing-library/react'
import { MemoryRouter } from 'react-router-dom'
import { expect } from 'vitest'
import { ToastProvider } from '../../components/synapse/Toast'
import { Alerting } from './Alerting'

export function renderAlerting(section = 'channels') {
  return render(
    <MemoryRouter initialEntries={[`/settings/alerting?section=${section}`]}>
      <ToastProvider><Alerting /></ToastProvider>
    </MemoryRouter>,
  )
}

export async function openNewChannel() {
  renderAlerting()
  fireEvent.click(await screen.findByRole('button', { name: 'Add channel' }))
}

function taskNavigation() {
  return within(screen.getByRole('navigation', { name: 'Alerting tasks' }))
}

export function selectAlertingTask(name: RegExp) {
  fireEvent.click(taskNavigation().getByRole('link', { name }))
}

export async function refreshHistory() {
  const previous = taskNavigation().getByRole('link', { current: 'page' })
  const history = taskNavigation().getByRole('link', { name: /Delivery history/ })
  if (previous !== history) fireEvent.click(history)
  const refresh = screen.getByRole('button', { name: 'Refresh delivery history and readiness' })
  await waitFor(() => expect(refresh).toBeEnabled())
  await act(async () => { fireEvent.click(refresh) })
  if (previous !== history && previous.isConnected) fireEvent.click(previous)
}
