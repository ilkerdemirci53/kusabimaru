package modules

import "testing"

func TestRegistryReadiness(t *testing.T) {
	reg, err := Registry()
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]bool{"ports": true, "kernel": true, "eol": false, "cron": false}
	for _, m := range reg.All() {
		ready, ok := want[m.Name()]
		if !ok {
			continue
		}
		if m.Ready() != ready {
			t.Errorf("%s: Ready() = %v, want %v", m.Name(), m.Ready(), ready)
		}
	}
}
