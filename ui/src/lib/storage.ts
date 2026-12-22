//  Copyright (C) 2026 Nethesis S.r.l.
//  SPDX-License-Identifier: GPL-3.0-or-later

import { getPreference, savePreference } from '@nethesis/vue-components'

// The site has no users: preferences are kept in the browser under one name
const VISITOR = 'visitor'

/** Reads a preference. Returns null if it is missing or the browser blocks the storage. */
export function loadChoice(name: string): unknown {
  try {
    return getPreference(name, VISITOR) ?? null
  } catch {
    return null
  }
}

export function saveChoice(name: string, value: unknown) {
  try {
    savePreference(name, value, VISITOR)
  } catch {
    // The choice lasts until the page is closed
  }
}
