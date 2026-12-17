import { expect, it } from 'vitest'
import { canTriage } from './roles'

it.each([undefined, '', 'owner', 'unknown'])('denies triage for an unrecognized or missing role (%s)', (role) => {
  expect(canTriage(role)).toBe(false)
})
