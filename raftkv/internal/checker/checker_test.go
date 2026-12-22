package checker

import "testing"

func op(kind, key, val string, found bool, call, ret int64) Op {
	return Op{Kind: kind, Key: key, Val: val, Found: found, Call: call, Ret: ret}
}

func TestCheck(t *testing.T) {
	info := func(o Op) Op { o.Info = true; return o }
	cases := []struct {
		name string
		ops  []Op
		ok   bool
	}{
		{"empty", nil, true},
		{"sequential", []Op{op("put", "a", "1", false, 1, 2), op("get", "a", "1", true, 3, 4)}, true},
		{"read missing", []Op{op("get", "a", "", false, 1, 2)}, true},
		{"stale read", []Op{op("put", "a", "1", false, 1, 2), op("get", "a", "", false, 3, 4)}, false},
		{"read old value after overwrite", []Op{
			op("put", "a", "1", false, 1, 2), op("put", "a", "2", false, 3, 4), op("get", "a", "1", true, 5, 6)}, false},
		{"concurrent write/read sees old", []Op{op("put", "a", "1", false, 1, 10), op("get", "a", "", false, 2, 3)}, true},
		{"concurrent write/read sees new", []Op{op("put", "a", "1", false, 1, 10), op("get", "a", "1", true, 2, 3)}, true},
		{"reads disagree on order", []Op{
			op("put", "a", "1", false, 1, 20), op("get", "a", "1", true, 2, 3), op("get", "a", "", false, 4, 5)}, false},
		{"delete then read", []Op{op("put", "a", "1", false, 1, 2), op("delete", "a", "", false, 3, 4), op("get", "a", "", false, 5, 6)}, true},
		{"read deleted value", []Op{op("put", "a", "1", false, 1, 2), op("delete", "a", "", false, 3, 4), op("get", "a", "1", true, 5, 6)}, false},
		{"indeterminate put observed", []Op{info(op("put", "a", "1", false, 1, 0)), op("get", "a", "1", true, 5, 6)}, true},
		{"indeterminate put unobserved", []Op{info(op("put", "a", "1", false, 1, 0)), op("get", "a", "", false, 5, 6)}, true},
		{"observed value from nowhere", []Op{op("get", "a", "9", true, 1, 2)}, false},
		{"keys are independent", []Op{op("put", "a", "1", false, 1, 2), op("get", "b", "", false, 3, 4)}, true},
	}
	for _, c := range cases {
		if got, _ := Check(c.ops); got != c.ok {
			t.Errorf("%s: got %v want %v", c.name, got, c.ok)
		}
	}
}
