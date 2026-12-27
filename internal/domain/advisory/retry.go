package advisory

import (
	"maps"
	"slices"
)

// Limit work even when each pass releases just one alias or displaces
// another record. Longer chains stay quarantined for the next import.
const maxRefusalPasses = 8

// RetryRefused retries documents in a stable order. A later replacement
// can release an alias needed by an earlier refusal. The caller removes
// resolved keys from refused and may add newly displaced documents.
// Leave unresolved entries in place for the caller's final accounting.
func RetryRefused[K comparable, V any](refused map[K]V, compare func(K, K) int, retry func(K, V) error) error {
	for pass := 0; pass < maxRefusalPasses && len(refused) > 0; pass++ {
		progressed := false
		for _, key := range slices.SortedFunc(maps.Keys(refused), compare) {
			entry, pending := refused[key]
			if !pending {
				continue
			}
			if err := retry(key, entry); err != nil {
				return err
			}
			if _, pending := refused[key]; !pending {
				progressed = true
			}
		}
		if !progressed {
			break
		}
	}
	return nil
}
