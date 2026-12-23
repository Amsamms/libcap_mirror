package cap

import (
	"syscall"
	"testing"
)

func TestSetModeNoPrivFailures(t *testing.T) {
	// The fake system calls change nothing, so this needs no privilege.
	for i, v := range []struct {
		badBound  Value
		badCapset int
		want      error
	}{
		{badBound: MaxBits()},
		{badBound: 0, want: syscall.EPERM},
		{badBound: MaxBits() - 1, want: syscall.EPERM},
		{badBound: MaxBits(), badCapset: 2, want: syscall.EACCES},
		{badBound: 3, badCapset: 2, want: syscall.EPERM},
	} {
		drops, capsets := 0, 0
		sc := &syscaller{
			w3: func(trap, a1, a2, a3 uintptr) (uintptr, uintptr, syscall.Errno) {
				switch {
				case trap == syscall.SYS_CAPSET:
					capsets++
					if capsets == v.badCapset {
						return 0, 0, syscall.EACCES
					}
				case trap == syscall.SYS_PRCTL && a1 == prCapBSetDrop:
					drops++
					if Value(a2) >= MaxBits() {
						return 0, 0, syscall.EINVAL
					}
					if Value(a2) == v.badBound {
						return 0, 0, syscall.EPERM
					}
				}
				return 0, 0, 0
			},
			w6: func(trap, a1, a2, a3, a4, a5, a6 uintptr) (uintptr, uintptr, syscall.Errno) {
				return 0, 0, 0
			},
		}
		if err := sc.setMode(ModeNoPriv); err != v.want {
			t.Errorf("[%d] got=%v, want=%v", i, err, v.want)
		}
		if want := int(MaxBits()); drops < want {
			t.Errorf("[%d] tried to drop %d bounding values, want=%d", i, drops, want)
		}
		if capsets != 2 {
			t.Errorf("[%d] called capset %d times, want=2", i, capsets)
		}
	}
}
