import { act, fireEvent, render, screen, waitFor } from '@testing-library/react'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { api } from '../../../lib/api'
import { DocumentSchedulePanel } from './DocumentSchedulePanel'
import type { Integration } from '../../../lib/types'

vi.mock('../../../lib/api', () => ({ api: { getTenantSettings: vi.fn() } }))
vi.mock('../../../lib/api/document-schedules', () => ({ documentSchedulesApi: { list: vi.fn(), runs: vi.fn(), save: vi.fn(), disable: vi.fn(), emailDestinations: vi.fn() } }))
vi.mock('../../../components/synapse/ConfirmDialog', () => ({ ConfirmDialog: ({ open, onConfirm }: { open: boolean; onConfirm: () => void }) => open ? <button onClick={onConfirm}>Confirm disable</button> : null }))

import { documentSchedulesApi } from '../../../lib/api/document-schedules'

const publishableIntegrations = [{ id: 'confluence-1', name: 'Confluence', provider: 'confluence-cloud' }] as Integration[]
const refreshIntegrations = async () => {}
const sources = [{ kind: 'engagement_report' as const, sourceRef: 'engagement:eng-1', label: 'Engagement report' }]

beforeEach(() => {
  vi.mocked(api.getTenantSettings).mockResolvedValue({ timeZone: 'UTC' } as never)
  vi.mocked(documentSchedulesApi.list).mockResolvedValue([])
  vi.mocked(documentSchedulesApi.runs).mockResolvedValue([])
  vi.mocked(documentSchedulesApi.emailDestinations).mockResolvedValue([{ id: 'mail-1', name: 'Security recipients', recipientCount: 2 }])
})

afterEach(() => { vi.restoreAllMocks(); vi.clearAllMocks(); vi.useRealTimers() })

const panelProps = { scope: 'engagement' as const, scopeID: 'eng-1', sources, refreshIntegrations, publishableIntegrations, canManage: true }
const saved = { id: 'schedule-1', enabled: true, frequency: 'weekly', weekday: 1, hour: 9, minute: 0, destination: 'email', emailChannelId: 'mail-1', timezone: 'Asia/Ho_Chi_Minh', nextDueAt: '2026-01-12T02:00:00Z', version: 1 }

describe('DocumentSchedulePanel', () => {
  it.each([
    ['2026-03-08T05:00:00Z', 'America/New_York', '02:30', '2026-03-08T07:00:00.000Z', '03:00', '07:00'],
    ['2026-11-01T04:00:00Z', 'America/New_York', '01:30', '2026-11-01T05:30:00.000Z', '01:30', '05:30'],
    ['2026-11-01T05:30:00Z', 'America/New_York', '01:30', '2026-11-08T06:30:00.000Z', '01:30', '06:30'],
    ['2026-09-05T16:00:00Z', 'America/Santiago', '00:30', '2026-09-06T04:00:00.000Z', '01:00', '04:00'],
  ])('previews the first valid schedule minute after %s in %s', async (now, zone, time, instant, localTime, tenantTime) => {
    vi.setSystemTime(new Date(now))
    render(<DocumentSchedulePanel {...panelProps} />)
    fireEvent.change(await screen.findByLabelText('Schedule timezone'), { target: { value: zone } })
    fireEvent.change(screen.getByLabelText('Schedule weekday'), { target: { value: '0' } })
    fireEvent.change(screen.getByLabelText('Schedule time'), { target: { value: time } })
    const preview = screen.getByLabelText('Next scheduled delivery')
    expect(preview).toHaveAttribute('datetime', instant)
    expect(preview).toHaveTextContent(localTime)
    expect(preview).toHaveTextContent(zone)
    expect(preview).toHaveTextContent(tenantTime)
    expect(preview).toHaveTextContent('UTC')
  })

  it('starts with the browser zone, clamps month end and prevents invalid wall time, zone or day', async () => {
    vi.setSystemTime(new Date('2026-02-05T00:00:00Z'))
    const resolved = new Intl.DateTimeFormat().resolvedOptions()
    vi.spyOn(Intl.DateTimeFormat.prototype, 'resolvedOptions').mockReturnValue({ ...resolved, timeZone: 'Asia/Ho_Chi_Minh' })
    render(<DocumentSchedulePanel {...panelProps} />)
    const zone = await screen.findByLabelText('Schedule timezone')
    expect(zone).toHaveValue('Asia/Ho_Chi_Minh')
    expect(screen.getByText(/browser time zone/i)).toBeInTheDocument()
    fireEvent.change(screen.getByLabelText('Schedule frequency'), { target: { value: 'monthly' } })
    const day = screen.getByLabelText('Schedule day')
    fireEvent.change(day, { target: { value: '31' } })
    const preview = screen.getByLabelText('Next scheduled delivery')
    expect(preview).toHaveAttribute('datetime', '2026-02-28T02:00:00.000Z')
    const save = screen.getByRole('button', { name: 'Schedule delivery' })
    fireEvent.change(day, { target: { value: '32' } })
    expect(save).toBeDisabled()
    fireEvent.change(day, { target: { value: '1' } })
    fireEvent.change(zone, { target: { value: '+07:00' } })
    expect(save).toBeDisabled()
    expect(screen.queryByLabelText('Next scheduled delivery')).not.toBeInTheDocument()
    fireEvent.change(zone, { target: { value: 'UTC' } })
    expect(save).toBeEnabled()
    fireEvent.change(screen.getByLabelText('Schedule time'), { target: { value: '' } })
    expect(save).toBeDisabled()
    expect(documentSchedulesApi.save).not.toHaveBeenCalled()
  })

  it('advances the preview while the panel stays open until the due minute', async () => {
    vi.useFakeTimers({ now: new Date('2026-01-01T12:00:00Z') })
    render(<DocumentSchedulePanel {...panelProps} />)
    await act(async () => {})
    fireEvent.change(screen.getByLabelText('Schedule timezone'), { target: { value: 'UTC' } })
    expect(screen.getByLabelText('Next scheduled delivery')).toHaveAttribute('datetime', '2026-01-05T09:00:00.000Z')
    await act(async () => { await vi.advanceTimersByTimeAsync(86_400_000) })
    await act(async () => { await vi.advanceTimersByTimeAsync(Date.parse('2026-01-05T09:00:00Z') - Date.now()) })
    expect(screen.getByLabelText('Next scheduled delivery')).toHaveAttribute('datetime', '2026-01-12T09:00:00.000Z')
  })

  it('keeps a saved instant and zone when the tenant zone changes', async () => {
    vi.mocked(documentSchedulesApi.list).mockResolvedValue([saved] as never)
    render(<DocumentSchedulePanel {...panelProps} canManage={false} />)
    expect(await screen.findByText(/Next due:/)).toHaveTextContent(/09:00.*Asia\/Ho_Chi_Minh.*02:00.*UTC/)
    vi.mocked(api.getTenantSettings).mockResolvedValue({ timeZone: 'America/New_York' } as never)
    fireEvent.click(screen.getByRole('button', { name: 'Refresh schedules' }))
    await waitFor(() => expect(screen.getByText(/Next due:/)).toHaveTextContent(/09:00.*Asia\/Ho_Chi_Minh.*21:00.*America\/New_York/))
    expect(documentSchedulesApi.save).not.toHaveBeenCalled()
  })

  it('keeps history and document scheduling usable when email and run history fail, with one safe refresh', async () => {
    vi.mocked(documentSchedulesApi.list).mockResolvedValue([saved] as never)
    vi.mocked(documentSchedulesApi.runs).mockRejectedValueOnce(new Error('Runs unavailable'))
    vi.mocked(documentSchedulesApi.emailDestinations).mockRejectedValueOnce(new Error('Email unavailable'))
    render(<DocumentSchedulePanel {...panelProps} />)
    expect(await screen.findByText(/Next due:/)).toBeInTheDocument()
    expect(screen.getByText(/recent run history is unavailable/i)).toBeInTheDocument()
    expect(screen.getByText(/email channels could not be loaded/i)).toBeInTheDocument()
    expect(screen.getByLabelText('Schedule destination')).toHaveValue('confluence-1')
    fireEvent.click(screen.getByRole('button', { name: 'Refresh schedules' }))
    await waitFor(() => expect(screen.queryByText(/recent run history is unavailable/i)).not.toBeInTheDocument())
    fireEvent.change(screen.getByLabelText('Schedule destination type'), { target: { value: 'email' } })
    expect(screen.getByLabelText('Schedule destination')).toHaveValue('mail-1')
    expect(documentSchedulesApi.save).not.toHaveBeenCalled()
  })

  it('does not report an empty schedule list on failure or retry the save when refresh fails', async () => {
    vi.mocked(documentSchedulesApi.list).mockRejectedValueOnce(new Error('Schedules unavailable.')).mockResolvedValueOnce([]).mockRejectedValueOnce(new Error('Refresh failed.'))
    vi.mocked(documentSchedulesApi.save).mockResolvedValue(saved as never)
    render(<DocumentSchedulePanel {...panelProps} />)
    expect(await screen.findByText(/Schedules unavailable/)).toBeInTheDocument()
    expect(screen.queryByText('No scheduled delivery')).not.toBeInTheDocument()
    fireEvent.click(screen.getByRole('button', { name: 'Refresh schedules' }))
    fireEvent.click(await screen.findByRole('button', { name: 'Schedule delivery' }))
    expect(await screen.findByText(/Schedule saved/i)).toBeInTheDocument()
    expect(await screen.findByText(/Refresh failed/)).toBeInTheDocument()
    fireEvent.click(screen.getByRole('button', { name: 'Refresh schedules' }))
    await waitFor(() => expect(screen.queryByText(/Refresh failed/)).not.toBeInTheDocument())
    expect(documentSchedulesApi.save).toHaveBeenCalledTimes(1)
  })

  it('keeps the chosen destination and calendar on a rejected save', async () => {
    vi.mocked(documentSchedulesApi.save).mockRejectedValueOnce(new Error('Schedule denied.'))
    render(<DocumentSchedulePanel {...panelProps} />)
    fireEvent.change(await screen.findByLabelText('Schedule destination type'), { target: { value: 'email' } })
    fireEvent.change(screen.getByLabelText('Schedule time'), { target: { value: '08:40' } })
    fireEvent.click(screen.getByRole('button', { name: 'Schedule delivery' }))
    expect(await screen.findByText(/Schedule denied/)).toBeInTheDocument()
    expect(screen.getByLabelText('Schedule destination')).toHaveValue('mail-1')
    expect(screen.getByLabelText('Schedule time')).toHaveValue('08:40')
    expect(screen.queryByText(/Schedule saved/)).not.toBeInTheDocument()
  })

  it('does not switch to a different delivery type after the only selected destination vanishes', async () => {
    vi.mocked(documentSchedulesApi.emailDestinations).mockResolvedValueOnce([{ id: 'mail-1', name: 'Team', recipientCount: 1 }]).mockResolvedValueOnce([])
    vi.mocked(documentSchedulesApi.save).mockResolvedValue(saved as never)
    render(<DocumentSchedulePanel {...panelProps} />)
    fireEvent.change(await screen.findByLabelText('Schedule destination type'), { target: { value: 'email' } })
    fireEvent.click(screen.getByRole('button', { name: 'Schedule delivery' }))
    expect(await screen.findByText('The selected destination is no longer available.')).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Schedule delivery' })).toBeDisabled()
    fireEvent.change(screen.getByLabelText('Schedule destination type'), { target: { value: 'confluence' } })
    expect(screen.getByRole('button', { name: 'Schedule delivery' })).toBeEnabled()
  })
  it('keeps disabled schedule history without offering another disable or future due time', async () => {
    vi.mocked(documentSchedulesApi.list).mockResolvedValue([{ id: 'disabled-schedule', enabled: false, frequency: 'weekly', weekday: 1, hour: 9, minute: 0, destination: 'email', timezone: 'UTC', nextDueAt: '2026-10-20T00:00:00Z', version: 2 }] as never)
    vi.mocked(documentSchedulesApi.runs).mockResolvedValue([{ id: 'run', dueAt: '2026-10-19T00:00:00Z', state: 'done', contentHash: 'a'.repeat(64), remoteVersion: 0, deliveredCount: 2, uncertainCount: 0, failedCount: 0, updatedAt: '2026-10-19T00:01:00Z' }])
    render(<DocumentSchedulePanel {...panelProps} />)
    expect(await screen.findByText(/Disabled · v2/)).toBeInTheDocument()
    expect(screen.getByText(/delivered 2, uncertain 0, failed 0/)).toBeInTheDocument()
    expect(screen.queryByText(/Next due:/)).not.toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Disable' })).not.toBeInTheDocument()
  })

  it('creates an engagement schedule from derived source and configured destination only', async () => {
    vi.mocked(documentSchedulesApi.save).mockResolvedValue({} as never)
    render(<DocumentSchedulePanel {...panelProps} />)
    fireEvent.change(await screen.findByLabelText('Schedule destination type'), { target: { value: 'email' } })
    fireEvent.change(screen.getByLabelText('Schedule frequency'), { target: { value: 'monthly' } })
    fireEvent.change(screen.getByLabelText('Schedule day'), { target: { value: '31' } })
    fireEvent.change(screen.getByLabelText('Schedule time'), { target: { value: '09:30' } })
    fireEvent.change(screen.getByLabelText('Schedule timezone'), { target: { value: 'Asia/Ho_Chi_Minh' } })
    fireEvent.click(screen.getByRole('button', { name: 'Schedule delivery' }))
    await waitFor(() => expect(documentSchedulesApi.save).toHaveBeenCalledWith(expect.objectContaining({ sourceKind: 'engagement_report', sourceRef: 'engagement:eng-1', scopeId: 'eng-1', destination: 'email', emailChannelId: 'mail-1', timezone: 'Asia/Ho_Chi_Minh', frequency: 'monthly', day: 31, hour: 9, minute: 30 })))
    expect(screen.queryByLabelText(/recipient/i)).not.toBeInTheDocument()
  })

  it('uses publishable connections and excludes manual Notion publishing', async () => {
    const connections = [
      { id: 'drive-1', name: 'Restricted Drive', provider: 'google-drive' },
      { id: 'sharepoint-1', name: 'Restricted SharePoint', provider: 'sharepoint' },
      { id: 'notion-1', name: 'Manual Notion', provider: 'notion' },
    ] as Integration[]
    vi.mocked(documentSchedulesApi.save).mockResolvedValue({} as never)
    render(<DocumentSchedulePanel scope="engagement" scopeID="eng-1" sources={sources} refreshIntegrations={refreshIntegrations} publishableIntegrations={connections} canManage />)
    expect(await screen.findByRole('option', { name: 'Restricted Drive' })).toBeInTheDocument()
    expect(screen.getByRole('option', { name: 'Restricted SharePoint' })).toBeInTheDocument()
    expect(screen.queryByRole('option', { name: 'Manual Notion' })).not.toBeInTheDocument()
    fireEvent.click(screen.getByRole('button', { name: 'Schedule delivery' }))
    await waitFor(() => expect(documentSchedulesApi.save).toHaveBeenCalledWith(expect.objectContaining({ destination: 'confluence', integrationId: 'drive-1' })))
  })

  it('keeps the selected email channel after saving and requires a replacement if it disappears', async () => {
    const channels = [{ id: 'mail-1', name: 'Security recipients', recipientCount: 2 }, { id: 'mail-2', name: 'Operations recipients', recipientCount: 3 }]
    vi.mocked(documentSchedulesApi.emailDestinations)
      .mockResolvedValueOnce(channels)
      .mockResolvedValueOnce(channels.map((item) => ({ ...item })))
      .mockResolvedValueOnce(channels.slice(0, 1))
    vi.mocked(documentSchedulesApi.save).mockResolvedValue({} as never)
    render(<DocumentSchedulePanel {...panelProps} />)
    fireEvent.change(await screen.findByLabelText('Schedule destination type'), { target: { value: 'email' } })
    const destination = screen.getByLabelText('Schedule destination')
    const save = screen.getByRole('button', { name: 'Schedule delivery' })
    fireEvent.change(destination, { target: { value: 'mail-2' } })
    fireEvent.click(save)
    await waitFor(() => expect(save).toBeEnabled())
    expect(destination).toHaveValue('mail-2')
    fireEvent.click(save)
    await waitFor(() => expect(screen.queryByRole('option', { name: /Operations recipients/ })).not.toBeInTheDocument())
    expect(destination).toHaveValue('')
    expect(save).toBeDisabled()
    expect(documentSchedulesApi.save).toHaveBeenNthCalledWith(2, expect.objectContaining({ emailChannelId: 'mail-2' }))
    fireEvent.change(destination, { target: { value: 'mail-1' } })
    expect(save).toBeEnabled()
  })

  it('does not let a stale scope response replace a newer scope', async () => {
    let resolveFirst: (value: any) => void = () => {}
    vi.mocked(documentSchedulesApi.list).mockImplementationOnce(() => new Promise((resolve) => { resolveFirst = resolve }) as never).mockResolvedValueOnce([])
    const { rerender } = render(<DocumentSchedulePanel scope="engagement" scopeID="eng-old" sources={sources} refreshIntegrations={refreshIntegrations} publishableIntegrations={publishableIntegrations} canManage={false} />)
    rerender(<DocumentSchedulePanel scope="engagement" scopeID="eng-new" sources={sources} refreshIntegrations={refreshIntegrations} publishableIntegrations={publishableIntegrations} canManage={false} />)
    resolveFirst([{ id: 'old', frequency: 'weekly', weekday: 1, hour: 9, minute: 0, destination: 'email', timezone: 'UTC', nextDueAt: '2026-10-20T00:00:00Z', version: 1 }])
    await screen.findByText('No scheduled delivery')
    expect(screen.queryByText(/Monday at/)).not.toBeInTheDocument()
  })

	it('shows aggregate run state without exposing recipient or raw delivery errors', async () => {
		vi.mocked(documentSchedulesApi.list).mockResolvedValue([{ id: 'schedule-1', frequency: 'weekly', weekday: 1, hour: 9, minute: 0, destination: 'confluence', timezone: 'UTC', nextDueAt: '2026-10-20T00:00:00Z', version: 3 }] as never)
		vi.mocked(documentSchedulesApi.runs).mockResolvedValue([{ id: 'run-1', dueAt: '2026-10-19T00:00:00Z', state: 'uncertain', contentHash: 'a'.repeat(64), remotePageId: 'page-1', remoteVersion: 4, deliveredCount: 1, uncertainCount: 1, failedCount: 0, updatedAt: '2026-10-19T00:01:00Z' }])
		render(<DocumentSchedulePanel {...panelProps} canManage={false} />)
		expect((await screen.findAllByText(/uncertain/)).length).toBeGreaterThan(0)
		expect(screen.getByText(/delivered 1, uncertain 1, failed 0/)).toBeInTheDocument()
		expect(screen.getByText(/page page-1 v4/)).toBeInTheDocument()
		expect(screen.getByText(/Document publishing/)).toBeInTheDocument()
		expect(screen.queryByText(/hidden@example|error_code|recipient/i)).not.toBeInTheDocument()
	})
})
