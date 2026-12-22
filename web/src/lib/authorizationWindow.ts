// The server accepts a run this many minutes before the authorization window starts and after it
// ends, to allow for clock differences between hosts (engagement.AuthorizationClockSkew). A docs
// test in docs/docs_authorization_window_drift_test.go keeps this value equal to the server's.
export const AUTHORIZATION_WINDOW_TOLERANCE_MINUTES = 2

export const AUTHORIZATION_WINDOW_TOLERANCE_NOTE =
  `Runs are accepted from ${AUTHORIZATION_WINDOW_TOLERANCE_MINUTES} minutes before the start until ` +
  `${AUTHORIZATION_WINDOW_TOLERANCE_MINUTES} minutes after the end, to allow for clock differences. ` +
  `Set the end at least ${AUTHORIZATION_WINDOW_TOLERANCE_MINUTES} minutes before testing must stop.`
