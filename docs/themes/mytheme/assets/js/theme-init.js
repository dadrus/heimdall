import { applyPreference, readPreference, watchSystemPreference } from './theme-preference.js'

// Runs before the stylesheet, avoiding the wrong theme on first paint.
applyPreference(readPreference())
watchSystemPreference()
