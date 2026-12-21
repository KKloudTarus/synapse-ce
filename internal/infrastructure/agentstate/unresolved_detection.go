package agentstate

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/platform/fssecurity"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

const maxUnresolvedDetections = 4096

// RetainUnresolved preserves the original redacted payload. A crash before P1
// advances may repeat the same write, but never replace a different record.
func (s *DetectionStore) RetainUnresolved(ctx context.Context, engagement shared.ID, record ports.SpoolRecord, reason string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := record.Validate(); err != nil {
		return err
	}
	if engagement.IsZero() || reason == "" || record.Kind != ports.SpoolRecordDetection {
		return shared.ErrValidation
	}
	body, err := json.Marshal(struct {
		Engagement shared.ID
		Reason     string
		Record     ports.SpoolRecord
	}{engagement, reason, record})
	if err != nil {
		return err
	}
	dir := filepath.Join(filepath.Dir(s.path), "unresolved-detections")
	s.unresolved.Lock()
	defer s.unresolved.Unlock()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	name := fmt.Sprintf("%x.json", sha256.Sum256([]byte(fmt.Sprintf("%s:%d:%d:%s", engagement, record.Position.Epoch, record.Position.Sequence, record.EventID))))
	path := filepath.Join(dir, name)
	old, err := os.ReadFile(path)
	if err == nil {
		if !bytes.Equal(old, body) {
			return fmt.Errorf("%w: unresolved detection changed", shared.ErrConflict)
		}
		return syncUnresolvedDir(dir)
	}
	if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	// Stop reclaiming P1 at capacity. Never evict an unresolved observation.
	files, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	if len(files) >= maxUnresolvedDetections {
		return fmt.Errorf("%w: unresolved detection directory full", shared.ErrSaturated)
	}
	if err := writeDetectionState(path, body); err != nil {
		return err
	}
	return syncUnresolvedDir(dir)
}

func syncUnresolvedDir(dir string) error {
	if !fssecurity.UnixModeEnforced() {
		return nil
	}
	for _, name := range []string{dir, filepath.Dir(dir)} {
		f, err := os.Open(name)
		if err != nil {
			return err
		}
		err = f.Sync()
		if closeErr := f.Close(); err != nil || closeErr != nil {
			return errors.Join(err, closeErr)
		}
	}
	return nil
}

var _ ports.UnresolvedDetectionStore = (*DetectionStore)(nil)
