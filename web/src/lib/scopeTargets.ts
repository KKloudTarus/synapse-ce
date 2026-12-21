// Engagement scope choices are separate from the targets supported by Recon.
export const CREATE_SCOPE_KINDS = ['repo', 'domain', 'host', 'url', 'image', 'cidr', 'process']
export const EDIT_SCOPE_KINDS = ['domain', 'ip', 'cidr', 'url', 'repo', 'image', 'process']

export const PROCESS_SCOPE_HINT = 'Use the exact process entity ID: pe_ followed by 32 lowercase hexadecimal characters. This identifies one process instance.'
// The server decides whether a local path is allowed (SYNAPSE_LOCAL_SCAN_ROOTS);
// the form only explains the rule so nobody reads every path as available.
export const SERVER_PATH_HINT = 'A server path works only when the operator has enabled local targets and the path is inside an allowed directory. The server checks this when you create the Assessment.'
