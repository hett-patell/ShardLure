package store

import (
	"context"
	"database/sql"
	"testing"
	"testing/synctest"
	"time"
)

func TestWithTxContextCompletesAfterWaitingForWriter(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		st := newTestStore(t, "writer-admission.db")
		st.writeMu.Lock()
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		done := make(chan error, 1)
		go func() {
			done <- st.WithTxContext(ctx, func(tx *sql.Tx) error { return nil })
		}()

		// Let the second transaction reach its timed retry before letting go.
		synctest.Wait()
		st.writeMu.Unlock()
		if err := <-done; err != nil {
			t.Errorf("contending transaction did not acquire the available writer: %v", err)
		}
		if !st.writeMu.TryLock() {
			t.Fatal("contending transaction left the writer locked")
		}
		st.writeMu.Unlock()
	})
}
