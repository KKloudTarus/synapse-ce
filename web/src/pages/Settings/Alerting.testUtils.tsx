import { fireEvent, render, screen } from '@testing-library/react'
import { MemoryRouter } from 'react-router-dom'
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
