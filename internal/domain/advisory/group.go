package advisory

import "slices"

// ConnectedGroup is a set of current observations that share ids, directly or through each other. It makes one canonical.
type ConnectedGroup struct {
	Observations []Observation
	// Owners names the canonical that holds each id of the group.
	Owners map[string]string
	// Released lists the ids that a canonical of another group holds. Their owner is written again in the same change,
	// so they can be taken from it.
	Released []string
}

// ConnectedGroups finds the group of ids and every group that must be written with it: one for each record that was joined
// only through a lost id, one for each canonical that holds an id of a group no record connects it to, and one for each
// other record that such a canonical still holds. The group of ids comes first. abandoned lists the canonicals whose id no
// current observation names.
//
// observations and owners read the current group under the caller's locks.
// aliases discovers other names to visit, once per previous canonical. Only
// discovery is cached: a later group still locks and reads its own rows.
func ConnectedGroups(ids, lost []string, observations func([]string) ([]Observation, error), owners func([]string) (map[string]string, error), aliases func([]string) ([]string, error)) (groups []ConnectedGroup, abandoned []string, err error) {
	member := map[string]int{} // id -> index of its group
	queued := map[string]bool{}
	expanded := map[string]bool{}
	retired := map[string]bool{}
	starts := [][]string{ids}
	enqueue := func(id string) {
		if !queued[id] {
			queued[id] = true
			starts = append(starts, []string{id})
		}
	}
	for _, id := range ids {
		queued[id] = true
	}
	for _, id := range lost {
		enqueue(id)
	}
	for i := 0; i < len(starts); i++ {
		start := starts[i]
		if _, grouped := member[start[0]]; grouped {
			continue
		}
		connected, err := observations(start)
		if err != nil {
			return nil, nil, err
		}
		names := slices.Clone(start)
		for _, observation := range connected {
			names = append(names, ObservationRecord{Observation: observation}.IdentityIDs()...)
		}
		names = uniqueSorted(names)
		held, err := owners(names)
		if err != nil {
			return nil, nil, err
		}
		var fresh []string
		for _, id := range names {
			queued[id] = true
			if owner, ok := held[id]; ok && !expanded[owner] {
				expanded[owner] = true
				fresh = append(fresh, owner)
			}
		}
		if len(fresh) > 0 {
			others, err := aliases(fresh)
			if err != nil {
				return nil, nil, err
			}
			for _, id := range uniqueSorted(append(others, fresh...)) {
				enqueue(id)
			}
		}
		if len(connected) == 0 {
			if held[start[0]] == start[0] {
				abandoned = append(abandoned, start[0])
				retired[start[0]] = true
			}
			continue
		}
		for _, id := range names {
			member[id] = len(groups)
		}
		groups = append(groups, ConnectedGroup{Observations: connected, Owners: held})
	}
	for i := range groups {
		for id, owner := range groups[i].Owners {
			if other, grouped := member[owner]; (grouped && other != i) || retired[owner] {
				groups[i].Released = append(groups[i].Released, id)
				delete(groups[i].Owners, id)
			}
		}
		slices.Sort(groups[i].Released)
	}
	return groups, abandoned, nil
}
