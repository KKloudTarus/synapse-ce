package correlation

import "testing"

func TestNormalizeKeepsTheTimelineDefaultsWithinThePageLimit(t *testing.T) {
	for _, tc := range []struct{ detection, page, wantDetection, wantPage int }{
		{0, 0, 64, 500},
		{0, 40, 40, 40},
		{0, 1000, 64, 1000},
		{20, 40, 20, 40},
	} {
		got := Config{MaxTimelineRefsPerDetection: tc.detection, MaxTimelineRefsPerPage: tc.page}.Normalize()
		if got.MaxTimelineRefsPerDetection != tc.wantDetection || got.MaxTimelineRefsPerPage != tc.wantPage {
			t.Errorf("limits %d per detection and %d per page became %d and %d, want %d and %d", tc.detection, tc.page,
				got.MaxTimelineRefsPerDetection, got.MaxTimelineRefsPerPage, tc.wantDetection, tc.wantPage)
		}
	}
}
